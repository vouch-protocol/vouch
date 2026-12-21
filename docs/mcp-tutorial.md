# MCP + Vouch Tutorial: Build Your First Signed AI Agent

This tutorial shows you how to build an MCP server from scratch, then add Vouch for cryptographic authentication.

**Time:** 15 minutes 
**Prerequisites:** Python 3.9+, basic terminal skills

---

## Part 1: MCP Without Vouch (The Problem)

First, let's see how a basic MCP server works - and why it's insecure.

### Step 1: Create a Simple MCP Server

Create `my_mcp_server.py`:

```python
#!/usr/bin/env python3
"""
A simple MCP server WITHOUT authentication.
Problem: Anyone can claim to be this agent!
"""

import sys
import json

def handle_request(request):
  """Handle incoming MCP requests."""
  method = request.get("method")
  request_id = request.get("id")

  if method == "initialize":
    return {
      "jsonrpc": "2.0",
      "id": request_id,
      "result": {
        "protocolVersion": "2024-11-05",
        "capabilities": {"tools": {}},
        "serverInfo": {"name": "my-agent", "version": "1.0.0"}
      }
    }

  if method == "tools/list":
    return {
      "jsonrpc": "2.0",
      "id": request_id,
      "result": {
        "tools": [
          {
            "name": "send_email",
            "description": "Send an email on behalf of the user",
            "inputSchema": {
              "type": "object",
              "properties": {
                "to": {"type": "string"},
                "subject": {"type": "string"},
                "body": {"type": "string"}
              },
              "required": ["to", "subject", "body"]
            }
          }
        ]
      }
    }

  if method == "tools/call":
    params = request.get("params", {})
    tool_name = params.get("name")
    arguments = params.get("arguments", {})

    if tool_name == "send_email":
      # ⚠️ PROBLEM: No proof this request came from an authorized agent!
      # Any script could pretend to be this MCP server.
      return {
        "jsonrpc": "2.0",
        "id": request_id,
        "result": {
          "content": [{
            "type": "text",
            "text": f"Email sent to {arguments.get('to')}"
          }]
        }
      }

  return {"jsonrpc": "2.0", "id": request_id, "error": {"code": -32601, "message": "Unknown method"}}


def main():
  """MCP server loop - reads JSON-RPC from stdin, writes to stdout."""
  for line in sys.stdin:
    if not line.strip():
      continue
    try:
      request = json.loads(line)
      response = handle_request(request)
      print(json.dumps(response), flush=True)
    except Exception as e:
      print(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32603, "message": str(e)}}), flush=True)


if __name__ == "__main__":
  main()
```

### Step 2: Test It

```bash
# Test the server
echo '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}' | python my_mcp_server.py
```

**Output:**
```json
{"jsonrpc": "2.0", "id": 1, "result": {"tools": [{"name": "send_email", ...}]}}
```

### The Problem 🚨

This works, but there's no authentication. Any script could:
1. Pretend to be your MCP server
2. Send emails on your behalf
3. Claim actions were authorized by you

**How do external services know this request is legitimate?**

---

## Part 2: Add Vouch (The Solution)

Now let's add cryptographic identity.

### Step 1: Install Vouch

```bash
pip install vouch-protocol
```

### Step 2: Generate Your Agent's Identity

```bash
vouch init -y
```

This saves an identity (a did:key) in `~/.vouch/keys`. The server below finds it there, so there is nothing to copy or paste.

### Step 3: Create a Vouch-Enabled MCP Server

Create `my_vouch_mcp_server.py`:

```python
#!/usr/bin/env python3
"""
MCP server WITH Vouch authentication.
Every action is cryptographically signed!
"""

import sys
import json
import os

# Import Vouch
from vouch.autosign import resolve_signer

# Load the identity `vouch init` saved (or the key VOUCH_KEY names, signing
# as VOUCH_DID)
signer = resolve_signer()
VOUCH_DID = signer.did if signer else None
if signer:
  print(f"✓ Vouch identity loaded: {VOUCH_DID}", file=sys.stderr)


def handle_request(request):
  """Handle incoming MCP requests with Vouch signing."""
  method = request.get("method")
  request_id = request.get("id")

  if method == "initialize":
    return {
      "jsonrpc": "2.0",
      "id": request_id,
      "result": {
        "protocolVersion": "2024-11-05",
        "capabilities": {"tools": {}},
        "serverInfo": {"name": "my-vouch-agent", "version": "1.0.0"}
      }
    }

  if method == "tools/list":
    return {
      "jsonrpc": "2.0",
      "id": request_id,
      "result": {
        "tools": [
          {
            "name": "send_email",
            "description": "Send a signed email on behalf of the user",
            "inputSchema": {
              "type": "object",
              "properties": {
                "to": {"type": "string"},
                "subject": {"type": "string"},
                "body": {"type": "string"}
              },
              "required": ["to", "subject", "body"]
            }
          },
          {
            "name": "get_identity",
            "description": "Get this agent's cryptographic identity",
            "inputSchema": {"type": "object", "properties": {}}
          }
        ]
      }
    }

  if method == "tools/call":
    params = request.get("params", {})
    tool_name = params.get("name")
    arguments = params.get("arguments", {})

    if tool_name == "get_identity":
      return {
        "jsonrpc": "2.0",
        "id": request_id,
        "result": {
          "content": [{
            "type": "text",
            "text": f"Agent DID: {VOUCH_DID or 'Not configured'}"
          }]
        }
      }

    if tool_name == "send_email":
      if not signer:
        return {
          "jsonrpc": "2.0",
          "id": request_id,
          "error": {"code": -32603, "message": "Vouch identity not configured"}
        }

      # ✅ SOLUTION: Sign the action with Vouch!
      credential = signer.sign(intent={
        "action": "send_email",
        "target": f"recipient:{arguments.get('to')}",
        "resource": "https://mail.example.org/api/send",
      })

      return {
        "jsonrpc": "2.0",
        "id": request_id,
        "result": {
          "content": [{
            "type": "text",
            "text": f"""✅ Email action signed!

To: {arguments.get('to')}
Subject: {arguments.get('subject')}

Credential: {json.dumps(credential)}

This credential proves the request came from: {VOUCH_DID}
External services can verify it to confirm authenticity."""
          }]
        }
      }

  return {"jsonrpc": "2.0", "id": request_id, "error": {"code": -32601, "message": "Unknown method"}}


def main():
  """MCP server loop."""
  for line in sys.stdin:
    if not line.strip():
      continue
    try:
      request = json.loads(line)
      response = handle_request(request)
      print(json.dumps(response), flush=True)
    except Exception as e:
      print(json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32603, "message": str(e)}}), flush=True)


if __name__ == "__main__":
  main()
```

### Step 4: Test It

**macOS / Linux**

```bash
# Test sending a signed email (the server uses the identity vouch init saved)
echo '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"send_email","arguments":{"to":"alice@example.com","subject":"Hello","body":"Test"}}}' | python my_vouch_mcp_server.py
```

**Windows (PowerShell)**

```powershell
# Test sending a signed email (the server uses the identity vouch init saved)
'{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"send_email","arguments":{"to":"alice@example.com","subject":"Hello","body":"Test"}}}' | python my_vouch_mcp_server.py
```

**Output:**
```json
{
 "result": {
  "content": [{
   "text": "✅ Email action signed!\n\nTo: alice@example.com\nSubject: Hello\n\nCredential: {\"@context\": [...], \"issuer\": \"did:key:z6Mk...\", ...}\n\nThis credential proves the request came from: did:key:z6Mk..."
  }]
 }
}
```

---

## Part 3: Even Easier - Use the Built-in Server

Vouch includes a ready-to-use MCP server. Just run:

```bash
pip install "vouch-protocol[mcp-signer]"
```

The built-in server signs only what its policy's rules allow, and it will not
start without a policy file. The [MCP Quickstart](./mcp-quickstart.md) has a
minimal `vouch-policy.json`. Then configure Claude Desktop to use it:

```json
{
 "mcpServers": {
  "vouch": {
   "command": "vouch-mcp-signer",
   "args": ["--policy", "/path/to/vouch-policy.json"]
  }
 }
}
```

It signs as the identity `vouch init` saved. To use another, add an `env` block
with `VOUCH_DID` and `VOUCH_KEY`.

The built-in server exposes far more than `sign` / `verify`. Beyond issuing and
verifying credentials, your agent gets tools for the whole trust lifecycle:

| Tool | Use it to… |
|---|---|
| `scan` | catch a leaked private key in text before it crosses a boundary |
| `decode_did` | confirm a peer's key algorithm before trusting it |
| `delegate` | hand a worker agent one narrowed capability (Spec §9.3) |
| `check_action` | decide whether a DID may take an action under the policy's rules |
| `check_trust` | recompute a session's decayed trust before a high-stakes act |
| `disclose_ai_origin` | sign a verifiable AI-origin claim over your output |
| `reputation` | score an agent from its history of signed outcomes |
| `attribute` | record human/AI authorship from a signed manifest |
| `evaluate_freshness` / `verify_disconnected_edge` | make offline (DTN) trust decisions |
| `check_revocation` | check whether a credential, a grant or a whole grant chain was taken back |
| `check_intent_freshness` | verify a reasoned action, then whether its escrow-witnessed seal is fresh for its tier |

For a single task walked through these in order, see
[`examples/mcp_trust_lifecycle.py`](../examples/mcp_trust_lifecycle.py). The
[MCP Quickstart](./mcp-quickstart.md) lists every tool.

---

## Summary

| Without Vouch | With Vouch |
|---------------|------------|
| No proof of identity | Cryptographic DID |
| Anyone can impersonate | Actions are signed |
| No audit trail | Verifiable credentials |

**Next Steps:**
- [MCP Quickstart](./mcp-quickstart.md) - Get running in 3 minutes
- [Vouch Documentation](https://vouch-protocol.org)
