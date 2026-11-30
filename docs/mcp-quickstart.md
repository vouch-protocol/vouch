# Vouch MCP Server - Quick Start

Cryptographically sign your AI agent's actions. Works with Claude Desktop, Cursor, and any MCP client.

> **v1.0 note.** The examples below use the legacy `Vouch-Token` HTTP
> header form (JWS Compact). New deployments should prefer the VC +
> Data Integrity path: `signer.sign(intent={...})` returns a
> credential that travels in the request body with content-type
> `application/vc+vouch` (the prior `application/vouch+credential+json`
> form is retained as a transitional alias). See the
> [Specification](https://vouch-protocol.com/specs/SPEC/) for the
> v1.0 normative spec. Both paths interoperate against the same DID.

---

## 🚀 Setup (3 Minutes)

### Step 1: Install

```bash
pip install vouch-protocol
```

### Step 2: Generate Identity (Copy-Paste Ready!)

```bash
vouch init --env
```

**Output (macOS / Linux):**
```bash
export VOUCH_DID='did:vouch:abc123...'
export VOUCH_PRIVATE_KEY='{"kty":"OKP","crv":"Ed25519",...}'
```

**Output (Windows / PowerShell):**
```powershell
$env:VOUCH_DID = "did:vouch:abc123..."
$env:VOUCH_PRIVATE_KEY = '{"kty":"OKP","crv":"Ed25519",...}'
```

> 💡 Copy these values - you'll paste them in the next step!

### Step 3: Configure Claude Desktop

Edit your config file:

| OS | Path |
|----|------|
| macOS | `~/Library/Application Support/Claude/claude_desktop_config.json` |
| Linux | `~/.config/Claude/claude_desktop_config.json` |
| Windows | `%APPDATA%\Claude\claude_desktop_config.json` |

```json
{
 "mcpServers": {
  "vouch": {
   "command": "vouch-mcp",
   "env": {
    "VOUCH_PRIVATE_KEY": "<paste your key here>",
    "VOUCH_DID": "did:vouch:abc123..."
   }
  }
 }
}
```

### Step 4: Restart Claude Desktop

You'll see 🛠️ tools with:
- **sign** - Sign any action
- **verify** - Verify a credential another agent presented
- **get_identity** - Show your DID
- **scan** - Scan text for leaked private keys before it crosses a trust boundary
- **decode_did** - Decode a DID key / Multikey and report its algorithm
- **delegate** - Issue a narrowed sub-delegation grant to a worker agent (pass `parent` and `to` to hand on a grant you hold; it returns the grant chain to give the worker)
- **check_action** - Decide if an agent's capabilities permit a tool call (Shield)
- **check_trust** - Recompute a session voucher's decayed trust vs a threshold
- **disclose_ai_origin** - Sign a disclosure that content is AI-generated
- **reputation** - Compute an agent's reputation from its outcome history
- **attribute** - Attribute authorship from a signed attribution manifest
- **evaluate_freshness** - Bounded-staleness revocation gate for offline/DTN use
- **verify_disconnected_edge** - Authenticate a disconnected-edge (DTN) credential
- **check_revocation** - Check a trusted issuer's credential against the status list the issuer signed (anything it cannot check is UNAVAILABLE, never ACTIVE)
- **check_intent_freshness** - Verify a reasoned action's signature, then whether its escrow-witnessed seal is fresh enough for its tier

---

## 💬 Try It!

> "What's my Vouch identity?"

> "Sign my intent to read my calendar"

Claude returns a cryptographic token:
```
Vouch-Token: eyJ0eXAiOiJKV1QiLCJhbGciOiJFZERTQSJ9...
```

---

## 🔧 Troubleshooting

### "VOUCH_PRIVATE_KEY or VOUCH_DID not set"

Your keys aren't being passed to the server. Check:
1. Did you paste the values from `vouch init --env`?
2. Is the JSON valid? (no trailing commas)

### Test the server manually

**macOS / Linux**

```bash
export VOUCH_DID='did:vouch:test'
export VOUCH_PRIVATE_KEY='{"kty":"OKP","crv":"Ed25519","x":"...","d":"..."}'

echo '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}' | vouch-mcp
```

**Windows (PowerShell)**

```powershell
$env:VOUCH_DID = "did:vouch:test"
$env:VOUCH_PRIVATE_KEY = '{"kty":"OKP","crv":"Ed25519","x":"...","d":"..."}'

'{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}' | vouch-mcp
```

---

## 📦 Links

- [Full MCP Tutorial](./mcp-tutorial.md) - Build your first MCP server with Vouch
- [GitHub](https://github.com/vouch-protocol/vouch)
- [MCP Specification](https://modelcontextprotocol.io)
