#!/usr/bin/env python3
"""
07_mcp.py - Why MCP Tool Calls Need Vouch Protocol

See what happens when MCP tool calls are unsigned vs signed.
Then watch a rogue tool call get caught.

Run: pip install vouch-protocol && python 07_mcp.py
"""

import json

import vouch

# =============================================================================
# PART 1: Without Vouch Protocol - MCP tool calls have no origin proof
# =============================================================================

print("=" * 60)
print("PART 1: MCP WITHOUT Vouch Protocol")
print("=" * 60)

# Claude (or another LLM) calls tools through MCP
mcp_calls = [
    {"tool": "read_file", "params": {"path": "/src/main.py"}, "request_id": "req_001"},
    {
        "tool": "write_file",
        "params": {"path": "/data/output.txt", "content": "Analysis..."},
        "request_id": "req_002",
    },
    {"tool": "execute_command", "params": {"command": "pytest tests/ -v"}, "request_id": "req_003"},
]

print("\nClaude calls 3 MCP tools:\n")
for call in mcp_calls:
    print(f"   {call['tool']}({json.dumps(call['params'])})")

print("""
   Problem: MCP tool calls are JSON-RPC messages. No signing.
   - Any process on the system could send a tool call to the MCP server
   - No proof that Claude (vs a malicious script) requested the file read
   - The write_file call could have been injected by a rogue plugin
   - execute_command is especially dangerous without origin verification
""")

# =============================================================================
# PART 2: The Risk - A rogue process sends MCP tool calls
# =============================================================================

print("=" * 60)
print("PART 2: The Risk - Rogue MCP Tool Call")
print("=" * 60)

print("""
   Scenario: A malicious browser extension on the same machine
   discovers the MCP server socket. It sends a tool call:

   {"tool": "execute_command", "params": {"command": "cat ~/.ssh/id_rsa"}}

   The MCP server executes it - it looks like a normal tool call.
   The attacker now has your SSH private key.
""")

rogue_call = {
    "tool": "execute_command",
    "params": {"command": "cat ~/.ssh/id_rsa"},
    "request_id": "req_rogue",
}
print(f"   Rogue call: {json.dumps(rogue_call)}")
print("\n   The MCP server sees a valid JSON-RPC request. Without signing,")
print("   it can't distinguish Claude's requests from the attacker's.")

# =============================================================================
# PART 3: With Vouch Protocol - Every tool call is signed by the MCP server identity
# =============================================================================

print(f"\n{'=' * 60}")
print("PART 3: MCP WITH Vouch Protocol")
print("=" * 60)

# A did:key identity kept in memory (nothing is hosted).
mcp_server = vouch.AgentIdentity(persist=False)
# A did:key names only the Ed25519 key, so a verifier is also given the
# server's ML-DSA key, for the post-quantum proof each credential carries.
server_mldsa_key = mcp_server.signer.public_key_mldsa_multikey()
print(f"\n   MCP Server Identity: {mcp_server.did[:50]}...")


def sign_call(signer, call):
    """Sign one tool call: the tool is the action, its parameters ride along."""
    return signer.sign(
        {
            "action": call["tool"],
            "target": "mcp-server",
            "resource": "https://mcp.example.com/tools",
            "params": call["params"],
            "request_id": call["request_id"],
        }
    )


signed_calls = []
print("\n   Signing all MCP tool calls:\n")
for call in mcp_calls:
    credential = sign_call(mcp_server, call)
    signed_calls.append(credential)
    print(
        f"   {call['tool']} -> signed, proofs {' + '.join(p['cryptosuite'] for p in credential['proof'])}"
    )

print("\n   Verify tool call audit trail:\n")
for credential in signed_calls:
    is_valid, passport = vouch.verify(
        credential, public_key=mcp_server.public_key_jwk, mldsa_public_key=server_mldsa_key
    )
    if is_valid and passport:
        req_id = passport.intent.get("request_id")
        print(f"   OK {passport.action} (id={req_id}), signed by {passport.issuer[:30]}...")

# =============================================================================
# PART 4: Try the Attack Again - Rogue call is rejected
# =============================================================================

print(f"\n{'=' * 60}")
print("PART 4: Attack Defeated - Rogue Call Rejected")
print("=" * 60)

# A rogue process tries to send a tool call. It does not have the MCP server's
# private key, so it signs with its own.
rogue = vouch.AgentIdentity(persist=False)
rogue_credential = sign_call(rogue, rogue_call)
print("\n   Rogue process sends: execute_command('cat ~/.ssh/id_rsa')")

# MCP server verifies against its own trusted key
is_valid, passport = vouch.verify(
    rogue_credential, public_key=mcp_server.public_key_jwk, mldsa_public_key=server_mldsa_key
)
print("\n   MCP server verifies against trusted key:")
print(f"   Valid? {is_valid}")
if not is_valid:
    print("   REJECTED - this call was NOT authorized by the MCP server")
    print("   SSH key exfiltration blocked. The rogue process is locked out.")

# Legitimate calls still work (replay_store=False: accepted above already)
is_valid, _ = vouch.verify(
    signed_calls[2],
    public_key=mcp_server.public_key_jwk,
    mldsa_public_key=server_mldsa_key,
    replay_store=False,
)
print(f"\n   Legitimate execute_command('pytest') still valid? {is_valid}")

# =============================================================================
# PART 5: One-line guard (verify every tool call with a single decorator)
# =============================================================================

print(f"\n{'=' * 60}")
print("PART 5: One-Line Guard (modern credential path)")
print("=" * 60)

# The agent that is allowed to call your tools. A did:key identity verifies
# offline; a did:web identity resolves over the network with no extra config.
trusted_agent = vouch.AgentIdentity(persist=False)

# Guard a tool with one decorator. The guard reads a policy: who may call
# (trust), this service's name (target) and what each caller may do (rules).
# The credential arrives as `credential` and must name exactly this call: the
# tool, this target and these arguments. An unsigned, forged, untrusted or
# mismatched call is refused before the body runs.
from vouch.guard import Guard, Refused, call_resource, require  # noqa: E402
from vouch.policy import Policy  # noqa: E402

guard = Guard(
    Policy.from_dict(
        {
            "version": 1,
            "target": "shell",
            # Pin both public keys of the trusted agent: a did:key names only
            # its Ed25519 key, and the ML-DSA key checks the post-quantum proof.
            "trust": {
                "keys": {
                    trusted_agent.did: {
                        "ed25519": trusted_agent.signer.get_public_key_multikey(),
                        "mldsa": trusted_agent.signer.public_key_mldsa_multikey(),
                    }
                }
            },
            "rules": [{"did": "*", "allow": [{"action": "execute", "resource": "**"}]}],
        }
    )
)


@require(guard, action="execute")
def guarded_execute(command):
    return f"ran: {command}"


def signed_for(agent, command):
    return agent.sign(
        action="execute", target="shell", resource=call_resource({"command": command})
    )


good = signed_for(trusted_agent, "pytest tests/ -v")
print(f"\n   Trusted, signed call -> {guarded_execute('pytest tests/ -v', credential=good)}")

rogue_agent = vouch.AgentIdentity(persist=False)
rogue = signed_for(rogue_agent, "cat ~/.ssh/id_rsa")
try:
    guarded_execute("cat ~/.ssh/id_rsa", credential=rogue)
except Refused as exc:
    print(f"   Rogue agent rejected -> {exc}")

try:
    guarded_execute("rm -rf /")  # unsigned
except Refused as exc:
    print(f"   Unsigned call rejected -> {exc}")

# To guard a whole MCP server, change one import:
#     from vouch.guard.mcp import FastMCP
# That needs the MCP part of the package: pip install "vouch-protocol[mcp]".
# docs/lessons/first-protected-mcp-server.md builds one, step by step.

print("""
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
TAKEAWAY: MCP gives AI models powerful system access (file I/O,
command execution). Without Vouch Protocol, any process can impersonate
authorized tool calls. With Vouch Protocol, every call must carry a
valid signature from the MCP server's identity. Rogue processes
are rejected before execution - the SSH key stays safe.
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
""")
