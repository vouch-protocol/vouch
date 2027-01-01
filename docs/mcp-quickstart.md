# Vouch MCP Server - Quick Start

Cryptographically sign your AI agent's actions. Works with Codex, Claude Code, Claude Desktop, Cursor, and any MCP client.

> **What it issues.** The server issues Verifiable Credentials with a Data
> Integrity proof. A credential travels in the `Vouch-Credential` request header
> (or in the `_meta` of an MCP tool call). See the
> [Specification](https://vouch-protocol.com/specs/SPEC/) for the
> normative spec.

---

> To let your AI assistant use a *protected* MCP server (such as one for your files or GitHub), you don't need this page. One command does it: `VOUCH_GRANT=grant.json vouch connect https://tools.example.org/mcp`. It signs each call on the way, and prints the line that adds the server to Codex or to Claude Code.

## Setup (3 Minutes)

### Step 1: Install

```bash
pip install "vouch-protocol[mcp-signer]"
```

The `mcp-signer` extra adds the official MCP SDK that the server needs, and installs the `vouch-mcp-signer` command. (`pip install vouch-mcp-signer` installs the same server on its own.)

### Step 2: Generate Identity

```bash
vouch init -y
vouch whoami
```

`vouch init` saves an identity (a did:key, which needs nothing hosted) in `~/.vouch/keys`, and `vouch whoami` prints its DID. `vouch-mcp-signer` finds that identity on its own, so there is no key to copy into a config file.

If your MCP client cannot read `~/.vouch/keys` (it runs on another machine or in a container), `vouch init --env` prints the saved identity's key as `VOUCH_DID` and `VOUCH_KEY` settings. Put those in the client's `env` block (Step 4).

### Step 3: Write a policy file

The server signs only what its policy's rules allow, and it will not start without a policy. This writes one, and lets the server sign those two actions and nothing else:

```bash
vouch policy init --signer --action read,send_email
```

It prints the line that adds the server to Codex, the line for Claude Code, and the line that starts the server by hand. `vouch policy check` prints every problem in a policy. The file lists, for each DID, the actions it may take. `trust` says whose credentials the server's `verify` tool accepts. A fuller one:

```json
{
  "version": 1,
  "trust": {
    "issuers": ["did:key:z6Mk..."],
    "keys": { "did:key:z6Mk...": { "ed25519": "z6Mk...", "mldsa": "u..." } }
  },
  "rules": [
    {
      "did": "did:key:z6Mk...",
      "allow": [{"action": "read", "target": "calendar", "resource": "https://api.example.org/calendar"}]
    }
  ]
}
```

A did:key names only one of the signer's two public keys, so `trust.keys` pins both. The `ed25519` value is the text after `did:key:`, and the signer prints the other with `vouch whoami --mldsa-key`. From 5.1.0 on you can pin the company alone: a grant made with `vouch delegate --to agent.txt`, where `agent.txt` is what the agent's `vouch whoami --keys` prints, names the agent's keys for you.

Two more settings are worth knowing. An `except` list on a rule keeps part of what it allows closed, such as `{"action": "read", "resource": "reports/**", "except": ["reports/private/**"]}`. And `"credential": {"maxGrantLifetime": "30d"}` caps how long a grant may last. A refusal says why in its `reason`, and often what to do next in `help`.

JSON needs nothing extra. A policy written as YAML (`vouch-policy.yaml`) also works once PyYAML is installed (`pip install "vouch-protocol[yaml]"`).

### Step 4: Add it to your AI assistant

**Codex.** Copy the line that Step 3 printed. It looks like this:

```bash
codex mcp add vouch -- /full/path/to/vouch mcp-signer --policy /full/path/to/vouch-policy.json
```

`vouch` is the name you give the server. Everything after `--` is the command Codex runs to start it.

**Claude Code.** The same, with its own line. `--scope user` means it is there in every folder you open:

```bash
claude mcp add --scope user vouch -- /full/path/to/vouch mcp-signer --policy /full/path/to/vouch-policy.json
```

**If somebody gave this agent a grant**, put `VOUCH_GRANT=grant.json` in front of the command in Step 3. The lines it prints then include the grant, and the server signs nothing that grant does not cover. The AI assistant cannot name a wider one.

**Claude Desktop.** It has no such command, so edit its config file:

| OS | Path |
|----|------|
| macOS | `~/Library/Application Support/Claude/claude_desktop_config.json` |
| Linux | `~/.config/Claude/claude_desktop_config.json` |
| Windows | `%APPDATA%\Claude\claude_desktop_config.json` |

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

Use the full path to your `vouch-policy.json`. To sign as an identity other than the one `vouch init` saved, add an `env` block with `VOUCH_DID` and `VOUCH_KEY` (a key file).

### Step 5: Restart your AI assistant

You'll see its tools. These are the ones most people use:
- **sign** - Sign one action your rules allow
- **verify** - Verify a credential another agent presented
- **get_identity** - Show your DID
- **scan** - Scan text for leaked private keys before it crosses a trust boundary
- **decode_did** - Decode a DID key / Multikey and report its algorithm
- **delegate** - Issue a narrowed sub-delegation grant to a worker agent (pass `parent` and `to` to hand on a grant you hold; it returns the grant chain to give the worker)
- **check_action** - Decide whether a DID may take one action on one resource under the policy's rules
- **check_trust** - Recompute a live pass's decayed trust vs a threshold
- **disclose_ai_origin** - Sign a disclosure that content is AI-generated
- **reputation** - Compute an agent's reputation from its outcome history
- **attribute** - Attribute authorship from a signed attribution manifest
- **evaluate_freshness** - Bounded-staleness revocation gate for offline/DTN use
- **verify_disconnected_edge** - Authenticate a disconnected-edge (DTN) credential
- **check_revocation** - Check whether a credential, a grant or a whole grant chain was taken back, by the status lists their issuers signed (anything it cannot check is UNAVAILABLE, never ACTIVE)
- **check_intent_freshness** - Verify a reasoned action's signature, then whether its escrow-witnessed seal is fresh enough for its tier

There are more, for sessions, for revoking and for robots. [The full list](../packages/vouch-mcp-signer/README.md#tools) says what each one takes.

---

## Try It

> "What's my Vouch identity?"

> "Sign a credential for action read, target calendar, resource https://api.example.org/calendar"

Claude returns a Verifiable Credential: a JSON document with your DID as the `issuer` and a `proof` that anyone can check. Ask for an action your policy's rules do not list and `sign` answers with a refusal instead.

---

## Troubleshooting

### `sign` is refused

The answer says why. If it says the DID is unknown, the policy's rules do not list the DID of the identity the server signs as: the answer names that DID and shows the entry to add, and `vouch whoami` prints the same DID.

### The server will not start

It prints every problem in the policy, one per line, with the place in the file. `vouch policy check vouch-policy.json` prints the same list. A policy with no rules for the server's own DID stops the server too, and the message names that DID.

### The server cannot find an identity

Run `vouch init -y` on the same machine and user the client runs as, or add `VOUCH_DID` and `VOUCH_KEY` (from `vouch init --env`) to the `env` block. Check that the config file is valid JSON (no trailing commas).

### A YAML policy is rejected

YAML needs PyYAML: `pip install "vouch-protocol[yaml]"`. Or save the same policy as JSON.

### Test the server manually

The server speaks JSON-RPC over standard input, one message per line, and a client must say `initialize` before it asks for `tools/list`. This sends all three messages:

**macOS / Linux**

```bash
printf '%s\n' '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"0"}}}' '{"jsonrpc":"2.0","method":"notifications/initialized"}' '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}' | vouch-mcp-signer --policy vouch-policy.json
```

**Windows (PowerShell)**

```powershell
@('{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"test","version":"0"}}}', '{"jsonrpc":"2.0","method":"notifications/initialized"}', '{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}') | vouch-mcp-signer --policy vouch-policy.json
```

The second reply lists the tools.

---

## 📦 Links

- [Full MCP Tutorial](./mcp-tutorial.md) - Build your first MCP server with Vouch
- [GitHub](https://github.com/vouch-protocol/vouch)
- [MCP Specification](https://modelcontextprotocol.io)
