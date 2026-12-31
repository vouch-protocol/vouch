# A Vouch-protected MCP server (TypeScript)

The TypeScript counterpart of [`examples/mcp_server/`](../mcp_server/). Same
four tools, same rules, same behaviour; the only difference is the language.

The one line that protects everything:

```ts
import { McpServer } from '@vouch-protocol-official/mcp-guard';
// was: import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
```

## 30-second setup

```bash
# Mint an identity, write the policy file, create files to act on. The Python example's
# setup script does this and prints the environment both servers need.
python3 examples/mcp_server/setup_demo.py --out /tmp/vouch-demo

cd examples/mcp_server_ts
npm install
npm run build

export VOUCH_FS_ROOT="/tmp/vouch-demo"
export VOUCH_POLICY="/tmp/vouch-demo/vouch-policy.json"   # written by the setup script

npm start
```

A credential minted by `vouch-mcp-signer` works against this server unchanged, because
both sides speak the same credential format and the same rules. That is the
point of running the same scene twice.

## Codex, Claude Code and Claude Desktop

One command stands between the AI assistant and this server, and signs each call.
Run it in this folder:

```bash
VOUCH_KEY=/tmp/vouch-demo/agent.key.json vouch connect --target files -- env VOUCH_FS_ROOT=/tmp/vouch-demo VOUCH_POLICY=/tmp/vouch-demo/vouch-policy.json node dist/server.js
```

It prints one line for Codex and one for Claude Code. Copy yours and run it.
For Claude Desktop, put this in its settings file, with the full path of `vouch`
from the last line it prints:

```json
{
  "mcpServers": {
    "files": { "command": "/full/path/to/vouch", "args": ["connect", "files"] }
  }
}
```

Ask for `reports/q3.txt` and the AI assistant reads it. Ask for `secrets/keys.txt`
and the server refuses.

## Two checks, not one

The rules reject `..` traversal in the policy string. That matching is lexical, so
it cannot see a symlink pointing out of the directory. This server therefore
also resolves every path and confines it to `VOUCH_FS_ROOT`. Policy matching and
filesystem confinement are different jobs and neither substitutes for the other.

See the package [README](../../packages/vouch-mcp-ts/README.md) for
configuration, resource binding, and refusal reasons.
