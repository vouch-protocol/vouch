# A Vouch-protected MCP server over SQLite

The same one-line integration as `examples/mcp_server/`, on a resource that is
not a file path.

```python
from vouch.guard.mcp import FastMCP          # was: from mcp.server import MCPServer (mcp 2.x)
                                             # or: from mcp.server.fastmcp import FastMCP (mcp 1.x)
```

This example exists to show that `vouch.guard.mcp.FastMCP` does not know or care what
a resource is. Here the policy unit is a **table name**:

```python
@mcp.tool(resource="{table}")
def run_query(table: str, where: str = "1=1") -> list[dict]: ...
```

so a rule can say:

```yaml
- { action: run_query, target: sqlite, resource: "public.*" }
```

A table name contains no `/`, so the whole string is one segment and `*` matches
any run of characters within it. The `.` is a literal character, not a wildcard.
`public.*` therefore permits `public.customers` and refuses
`internal.salaries`.

## Run it

```bash
pip install "vouch-protocol[mcp]"

export VOUCH_POLICY="examples/mcp_server_sqlite/vouch-policy.json"

python3 examples/mcp_server_sqlite/server.py
```

Edit `vouch-policy.json` to name your agent's DID first. `setup_demo.py` in the
filesystem example mints one if you need it.

## One thing worth noticing

The table name is authorisation-checked before the query runs, and it is *still*
quoted before it reaches SQL. An authorisation check answers "may this agent
touch this table"; it is not an input sanitiser and should never be asked to be
one. Two different jobs.
