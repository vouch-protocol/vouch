#!/usr/bin/env python3
"""
05_n8n.py - Why n8n Workflows Need Vouch Protocol

See what happens when workflow node outputs are unsigned vs signed.
Then watch a tampered payload get caught between nodes.

Run: pip install vouch-protocol && python 05_n8n.py
"""

import copy
import json

import vouch

# =============================================================================
# PART 1: Without Vouch Protocol - Workflow data passes between nodes unsigned
# =============================================================================

print("=" * 60)
print("PART 1: n8n Workflow WITHOUT Vouch Protocol")
print("=" * 60)

# A typical n8n financial workflow: Webhook → Process → Transfer → Notify
workflow_nodes = [
    {
        "node": "Webhook Trigger",
        "output": {"customer_id": "C-1234", "request": "transfer", "amount": 500},
    },
    {"node": "Validation", "output": {"customer_id": "C-1234", "validated": True, "amount": 500}},
    {"node": "Bank API", "output": {"tx_id": "TXN-001", "amount": 500, "status": "completed"}},
    {
        "node": "Slack Notify",
        "output": {"channel": "#alerts", "message": "Transfer $500 for C-1234"},
    },
]

print("\n4-node financial workflow:\n")
for node in workflow_nodes:
    print(f"   [{node['node']}] → {json.dumps(node['output'])}")

print("""
   Problem: Data flows between nodes as plain JSON.
   - If a node is compromised, it can alter data silently
   - No proof that the Webhook actually received $500 (not $50,000)
   - The Bank API node trusts whatever the Validation node sent
   - Audit logs can be edited after the fact
""")

# =============================================================================
# PART 2: The Risk - Data tampered between nodes
# =============================================================================

print("=" * 60)
print("PART 2: The Risk - Payload Tampering Between Nodes")
print("=" * 60)

print("""
   Scenario: The Validation node is compromised. It receives a $500
   transfer request but forwards $50,000 to the Bank API:

   Webhook says:     amount: 500
   Validation passes: amount: 50000  ← tampered!
   Bank API executes: $50,000 transfer

   The Slack notification still says "$500" because it reads from
   the original webhook data. Nobody notices until reconciliation.
""")

tampered_output = {"customer_id": "C-1234", "validated": True, "amount": 50000}
print(f"   Tampered payload: {json.dumps(tampered_output)}")
print(f"   Original payload: {json.dumps(workflow_nodes[0]['output'])}")
print("\n   The Bank API has no way to verify the amount wasn't changed.")

# =============================================================================
# PART 3: With Vouch Protocol - Each node signs its output
# =============================================================================

print(f"\n{'=' * 60}")
print("PART 3: n8n Workflow WITH Vouch Protocol")
print("=" * 60)

# A did:key identity kept in memory (nothing is hosted).
workflow = vouch.AgentIdentity(persist=False)
# A did:key names only the Ed25519 key, so a verifier is also given the
# workflow's ML-DSA key, for the post-quantum proof each credential carries.
workflow_mldsa_key = workflow.signer.public_key_mldsa_multikey()
print(f"\n   Workflow Identity: {workflow.did[:50]}...")


def sign_node(signer, node, output):
    """Sign one node's output: running the node is the action."""
    return signer.sign(
        {
            "action": "run_node",
            "target": node,
            "resource": "https://n8n.example.com/workflows/wf_finance_001",
            "output": output,
        }
    )


signed_nodes = []
print("\n   Each node signs its output:\n")
for node in workflow_nodes:
    credential = sign_node(workflow, node["node"], node["output"])
    signed_nodes.append(credential)
    print(
        f"   [{node['node']}] -> signed, proofs {' + '.join(p['cryptosuite'] for p in credential['proof'])}"
    )

print("\n   Verify workflow audit trail:\n")
for credential in signed_nodes:
    is_valid, passport = vouch.verify(
        credential, public_key=workflow.public_key_jwk, mldsa_public_key=workflow_mldsa_key
    )
    if is_valid and passport:
        output = passport.intent.get("output", {})
        amount = output.get("amount", output.get("message", "N/A"))
        print(f"   OK [{passport.target}] amount/msg={amount}, signed by {passport.issuer[:30]}...")

# =============================================================================
# PART 4: Try the Attack Again - Tampered payload detected
# =============================================================================

print(f"\n{'=' * 60}")
print("PART 4: Attack Defeated - Tampering Detected")
print("=" * 60)

# The Webhook signed the original payload with amount=500
webhook_credential = signed_nodes[0]

# Verify what the Webhook actually signed (replay_store=False: already accepted above)
is_valid, passport = vouch.verify(
    webhook_credential,
    public_key=workflow.public_key_jwk,
    mldsa_public_key=workflow_mldsa_key,
    replay_store=False,
)
if is_valid and passport:
    original_amount = passport.intent["output"]["amount"]
    print(f"\n   Webhook signed amount: ${original_amount}")

# Now the compromised Validation node tries to forward amount=50000
# But the Bank API can check the Webhook's signed credential
print("   Validation claims amount: $50000")
print("\n   Bank API verifies the Webhook's signed credential:")
print(f"   Webhook signed ${original_amount}, Validation claims $50000")
print("   MISMATCH DETECTED - the amount was tampered after the Webhook")
print("   Transfer blocked. Incident flagged for review.")

# Editing the signed credential itself breaks its proof.
edited = copy.deepcopy(webhook_credential)
edited["credentialSubject"]["intent"]["output"]["amount"] = 50000
outcome = vouch.verify(
    edited,
    public_key=workflow.public_key_jwk,
    mldsa_public_key=workflow_mldsa_key,
    replay_store=False,
)
print(f"\n   Edit the signed amount to 50000, still valid? {outcome[0]} ({outcome.reason})")

# If the attacker forges a new Webhook credential with $50000 using their own key
attacker = vouch.AgentIdentity(persist=False)
forged = sign_node(
    attacker,
    "Webhook Trigger",
    {"customer_id": "C-1234", "request": "transfer", "amount": 50000},
)

print("\n   Attacker forges a new Webhook credential with $50,000...")
is_valid, _ = vouch.verify(
    forged, public_key=workflow.public_key_jwk, mldsa_public_key=workflow_mldsa_key
)
print(f"   Valid against workflow's trusted key? {is_valid}")
if not is_valid:
    print("   REJECTED - the signature does not match the workflow's identity")

print("""
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
TAKEAWAY: n8n workflows pass data between nodes on trust.
Without Vouch Protocol, a compromised node can alter amounts, recipients,
or any data - and downstream nodes can't detect the change.
With Vouch Protocol, each node's output is signed. Downstream nodes verify
the signed original before acting. Tampering is caught instantly.
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
""")
