# Vouch MCP Server - Quick Start

Cryptographically sign your AI agent's actions. Works with Claude Desktop, Cursor, and any MCP client.

> **v1.0 note.** The server issues Verifiable Credentials with a Data
> Integrity proof. A credential travels in the request body with content-type
> `application/vc+vouch` (the prior `application/vouch+credential+json`
> form is retained as a transitional alias). See the
> [Specification](https://vouch-protocol.com/specs/SPEC/) for the
> v1.0 normative spec.

---

## Setup (3 Minutes)

### Step 1: Install

```bash
pip install "vouch-protocol[mcp]"
```

The `mcp` extra adds the official MCP SDK that the server needs. It installs the `vouch-mcp` command too.

### Step 2: Generate Identity

```bash
vouch init -y
vouch whoami
```

`vouch init` saves an identity (a did:key, which needs nothing hosted) in `~/.vouch/keys`, and `vouch whoami` prints its DID. `vouch-mcp` finds that identity on its own, so there is no key to copy into a config file.

If your MCP client cannot read `~/.vouch/keys` (it runs on another machine or in a container), `vouch init --env` prints the saved identity's key as `VOUCH_DID` and `VOUCH_PRIVATE_KEY` settings. Put those in the client's `env` block (Step 4).

### Step 3: Write a rules file

The server signs only what its rules allow, and with no rules file it signs nothing. A rules file lists each DID and the actions it may take. Save this as `rules.json`, with your own DID from `vouch whoami` in place of the placeholder:

```json
{
  "version": 2,
  "rules": [
    {
      "did": "did:key:z6Mk...",
      "allow": [{"action": "read", "target": "calendar", "resource": "https://api.example.org/calendar"}]
    }
  ],
  "deny_default": true
}
```

JSON rules need nothing extra. A rules file written as YAML (`rules.yaml`) also works once PyYAML is installed (`pip install pyyaml`).

### Step 4: Configure Claude Desktop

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
    "VOUCH_RULES": "/path/to/rules.json"
   }
  }
 }
}
```

Use the full path to your `rules.json`. To sign as an identity other than the one `vouch init` saved, add `VOUCH_DID` and `VOUCH_PRIVATE_KEY` to `env`.

### Step 5: Restart Claude Desktop

You'll see 🛠️ tools with:
- **sign** - Sign one action your rules allow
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

## Try It

> "What's my Vouch identity?"

> "Sign a credential for action read, target calendar, resource https://api.example.org/calendar"

Claude returns a Verifiable Credential: a JSON document with your DID as the `issuer` and a `proof` that anyone can check. Ask for an action your rules file does not list and `sign` answers with a refusal instead.

---

## Troubleshooting

### `sign` is refused

The answer says why. If it says the DID is unknown, the rules file does not list the DID of the identity the server signs as: the answer names that DID and shows the entry to add, and `vouch whoami` prints the same DID. If no rules file is set, the answer names `VOUCH_RULES` and shows a minimal rules file.

### The server cannot find an identity

Run `vouch init -y` on the same machine and user the client runs as, or add `VOUCH_DID` and `VOUCH_PRIVATE_KEY` (from `vouch init --env`) to the `env` block. Check that the config file is valid JSON (no trailing commas).

### A YAML rules file is rejected

YAML rules need PyYAML: `pip install pyyaml`. Or save the same rules as JSON.

### Test the server manually

The server speaks JSON-RPC over standard input, one message per line, and a client must say `initialize` before it asks for `tools/list`. This sends all three messages:

**macOS / Linux**

```bash
printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"0"}}}' '{"jsonrpc":"2.0","method":"notifications/initialized"}' '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}' | vouch-mcp
```

**Windows (PowerShell)**

```powershell
@('{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"0"}}}', '{"jsonrpc":"2.0","method":"notifications/initialized"}', '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}') | vouch-mcp
```

The second reply lists the tools.

---

## 📦 Links

- [Full MCP Tutorial](./mcp-tutorial.md) - Build your first MCP server with Vouch
- [GitHub](https://github.com/vouch-protocol/vouch)
- [MCP Specification](https://modelcontextprotocol.io)
