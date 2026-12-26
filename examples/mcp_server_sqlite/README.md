# An MCP server over SQLite, guarded by Vouch Protocol

The same one-line integration as `examples/mcp_server/`, on a resource that is
not a file path.

```python
from vouch.guard.mcp import FastMCP          # was: from mcp.server import MCPServer (mcp 2.x)
                                             # or: from mcp.server.fastmcp import FastMCP (mcp 1.x)
```

`vouch.guard.mcp.FastMCP` does not know or care what a resource is. Here it
starts with a **table name**.

## The tools

| Tool | What the agent signs |
|---|---|
| `read_table(table)` | `{table}`, such as `public.customers` |
| `find_rows(table, column, value)` | `{table}/{column}/{value}`, such as `public.customers/name/Ada` |
| `update_row(table, row_id, column, value)` | `{table}/{row_id}/{column}/{value}` |
| `delete_row(table, row_id)` | `{table}/{row_id}` |

Every argument is part of what the agent signs:

```python
@mcp.tool(resource="{table}/{column}/{value}")
def find_rows(table: str, column: str, value: str) -> list[dict]: ...
```

So a credential for `find_rows` with `name` = `Ada` works for that one call. It
can't be used to look for `Grace`, or to look in another column. Each read
returns at most 100 rows.

## The policy

`vouch-policy.json` allows two things:

```json
{ "action": "read_table", "resource": "public.*" },
{ "action": "find_rows",  "resource": "public.*/**" }
```

`*` matches any text within one part between `/` signs, and `.` is an ordinary
character, so `public.*` matches `public.customers`. `**` matches any number of
parts, so `public.*/**` matches `public.customers/name/Ada`. Neither one
matches `internal.salaries`, so every call that names it is refused.

`update_row` and `delete_row` are left out of the policy on purpose. Every call
to them is refused, however well it is signed. So this agent can read the data
and can't change it. To let an agent change rows, add an entry for that tool,
such as `{ "action": "update_row", "resource": "public.*/**" }`.

## Run it

```bash
pip install "vouch-protocol[mcp]"

export VOUCH_POLICY="examples/mcp_server_sqlite/vouch-policy.json"

python3 examples/mcp_server_sqlite/server.py
```

First put your agent's DID in the rules. One command writes the same rules for
it (`--force` replaces the example file):

```bash
vouch policy init examples/mcp_server_sqlite/vouch-policy.json --force --root did:key:z6Mk... --target sqlite --action read_table,find_rows --resource 'public.*' --resource 'public.*/**'
```

`vouch whoami` prints your DID. The rules then trust that DID, and anyone it
gives a grant to, and still allow only reading. The server reads the rules when
it starts, so restart it after a change.

## One thing worth noticing

The policy decides which tables a call may reach. The server's own code decides
what the SQL does. Each tool checks the table, and any column it names,
against the database itself and quotes them. A value goes to SQLite as a bound
parameter, never as part of the SQL text, and it is compared and stored as the
same text the policy saw. An unknown table or column gets a short error. Two
different jobs, and the example does both.
