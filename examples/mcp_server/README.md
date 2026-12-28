# A Vouch-protected MCP server

An ordinary filesystem MCP server exposing `read_file`, `write_file`,
`delete_file` and `list_dir`. The only thing that makes it Vouch-protected is
one import:

```python
from vouch.guard.mcp import FastMCP          # was: from mcp.server import MCPServer (mcp 2.x)
                                             # or: from mcp.server.fastmcp import FastMCP (mcp 1.x)
```

Every tool registered on that server is protected by default. Before a tool body
runs, the call must arrive with a Vouch Credential that verifies, that was
issued by a trusted DID, that authorises *this exact call*, and that the policy's
rules permit. Any failure is refused and the body is never entered.

This is the receiving side of Vouch Protocol. `vouch-mcp-signer` is a **signer**: it holds a key
and issues credentials. It cannot stop anyone from calling a different tool
server. The check has to live where the work happens, which is here.

## 30-second setup

```bash
pip install "vouch-protocol[mcp,mcp-signer]"

# Mint an identity, write rules, create files to act on.
python3 examples/mcp_server/setup_demo.py --out /tmp/vouch-demo
```

That prints the environment to export. Then:

```bash
export VOUCH_FS_ROOT="/tmp/vouch-demo"
export VOUCH_POLICY="/tmp/vouch-demo/vouch-policy.json"

python3 examples/mcp_server/server.py
```

## Codex, Claude Code and Claude Desktop

One command stands between the AI assistant and this server, and signs each call:

```bash
VOUCH_KEY=/tmp/vouch-demo/agent.key.json vouch connect --target files -- env VOUCH_FS_ROOT=/tmp/vouch-demo VOUCH_POLICY=/tmp/vouch-demo/vouch-policy.json python3 examples/mcp_server/server.py
```

It shows what each tool's calls are signed for, and prints one line for Codex and
one for Claude Code. Copy yours and run it. For Claude Desktop, put this in its
settings file, with the full path of `vouch` from the last line it prints:

```json
{
  "mcpServers": {
    "files": { "command": "/full/path/to/vouch", "args": ["connect", "files"] }
  }
}
```

Ask for `reports/q3.txt` and the AI assistant reads it. Ask for `secrets/keys.txt`
and the server refuses.

### With the signer as a server of its own

The AI assistant can also sign by itself, one step at a time. That shows what goes
on, and it is more work for the model:

```json
{
  "mcpServers": {
    "vouch": {
      "command": "vouch-mcp-signer",
      "args": ["--policy", "/tmp/vouch-demo/vouch-policy.json"],
      "env": {
        "VOUCH_DID": "did:key:z6Mk...",
        "VOUCH_KEY": "/tmp/vouch-demo/agent.key.json"
      }
    },
    "files": {
      "command": "python3",
      "args": ["/path/to/vouch-protocol/examples/mcp_server/server.py"],
      "env": {
        "VOUCH_FS_ROOT": "/tmp/vouch-demo",
        "VOUCH_POLICY": "/tmp/vouch-demo/vouch-policy.json",
        "PYTHONPATH": "/path/to/vouch-protocol"
      }
    }
  }
}
```

Two servers: `vouch` issues credentials, `files` demands them. Ask Claude to sign
`read_file` on `reports/q3.txt` with the first, then call the second with the
credential it got back.

## Configuration

| Variable | Required | Meaning |
|---|---|---|
| `VOUCH_FS_ROOT` | yes | Directory this server confines itself to |
| `VOUCH_POLICY` | yes (or `./vouch-policy.json`) | The policy: who may call (`trust`), the `target`, and the `rules` |

A missing required variable makes the server **refuse to start**. It never
starts unprotected.

Status-list lookups are on by default. To skip them, set `checks.revocation` to `false` in the policy file.

## What a decision looks like

One structured line per call, on stderr:

```
ALLOW  did:key:z6Mkgym...  read_file  reports/q3.txt args=sha256:8eaed9be67cd4415
DENY   did:key:z6Mkgym...  sha256:c9f8123bd2726fc2  sha256:01bfcb1bdc4d00ce args=sha256:4517fe3264c7cc74  resource outside scope
DENY   did:key:z6Mkgym...  sha256:c9f8123bd2726fc2  sha256:261960d654272769 args=sha256:2ef12a882df5a3fc  credential does not match request (intent.resource does not match these arguments)
DENY   -  sha256:c9f8123bd2726fc2  sha256:5f896c8de32d4a15 args=sha256:8eaed9be67cd4415  no credential
```

On a refused call, the tool name and the resource are the caller's own words,
so the line shows a short digest of each (`sha256:c9f8123bd2726fc2` is
`read_file`, `sha256:01bfcb1bdc4d00ce` is `secrets/keys.txt`). The digest of
the arguments follows the resource's, as on an allowed line. The detail in
brackets is in fixed words. The same text always gives the same digest. An
issuer your policy names is shown as written. See
`docs/observability/opentelemetry.md`.

Refusal reasons are stable strings you can grep and alert on: `no credential`,
`credential not readable`, `credential did not verify`, `credential revoked`, `untrusted issuer`,
`credential does not match request`, `no matching rule`, `resource outside
scope`, `unknown did`, `invalid resource`, `malformed rules`.

## The rules

The `rules` of `vouch-policy.json` match on the same three fields the
credential binds. Both servers read the same file:

```json
{
  "version": 1,
  "target": "files",
  "trust": { "issuers": ["did:key:z6Mk..."] },
  "rules": [
    { "did": "did:key:z6Mk...", "allow": [{ "action": "read_file", "resource": "reports/**" }] }
  ]
}
```

To write rules like these for your own agent, one command does it:

```bash
vouch policy init --root did:key:z6Mk... --target files --action read_file,list_dir --resource reports
```

`--root` names whose signature counts (`vouch whoami` prints your DID). The
rules are an allow-list for every caller, roots included, and a grant can only
make a permission smaller. The server reads the file when it starts, so restart
it after a change.

A **segment** is the text between `/` separators. `*` matches exactly one
segment and never crosses a `/`; `**` matches any number, including zero. So
`reports/**` covers `reports/q3.txt` and `reports/2026/q3.txt`, but not
`secrets/keys.txt`.

Resources are normalised before matching: `..` and `.` are resolved, leading and
duplicate slashes collapse, and anything climbing above the root is refused
outright. `reports/../etc/passwd` becomes `etc/passwd` and does not match
`reports/**`.

That normalisation is lexical. It cannot see a symlink pointing out of the
directory, so this server *also* resolves every path and confines it to
`VOUCH_FS_ROOT`. Policy matching and filesystem confinement are two different
jobs and neither substitutes for the other.

## Resource binding

By default a credential authorises exactly one call with exactly one set of
arguments: `intent.resource` is the JCS canonicalisation of the whole argument
dict. Change any argument and the credential no longer matches.

The tools here say what each call acts on instead:

```python
@mcp.tool(resource="{path}")
def read_file(path: str) -> str: ...
```

Now `intent.resource` is the path, which is what lets a rule say `reports/**`,
or a grant say `reports`, and mean it. Clients read the template in the tool's
description. That is a deliberate loosening, and a policy decision the tool
author is making. Treat it with the same seriousness as `unprotected=True`.

## Opting a tool out

```python
@mcp.tool(unprotected=True)
def health() -> str:
    return "ok"
```

Logs a warning when it is registered and on every call. Anything reachable
without a credential should be something you would be happy to see called by
anyone.

## Related

- `examples/mcp_server_sqlite/` - the same one-line integration over a
  database. Each call is signed for every argument it takes, and the policy
  lets the agent read the `public.*` tables and change nothing.
- `docs/design/shield-v2-and-protected-mcp.md` - the rule schema and the glob
  and normalisation spec.
