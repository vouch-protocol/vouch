# Tool listing vectors

What a guarded MCP server tells agents to sign: in the listing of each tool, and
in the server's `instructions`. The Python guard (`vouch/guard/mcp.py`) made the
file:

```
PYTHONPATH=. python test-vectors/tool-listing/generate.py          # write it
PYTHONPATH=. python test-vectors/tool-listing/generate.py --check  # is it up to date?
```

| Language | Command |
|---|---|
| Python | `pytest tests/test_guard_extra_vectors.py -k listing` |
| TypeScript | `cd packages/vouch-mcp-ts && npx vitest run src/tool-listing-vector.test.ts` |

## tools

| Member | What it is |
|---|---|
| `tool` | The tool, as the server lists it without a guard. |
| `resource` | The template that says what a call acts on. Null: all of its arguments. `{"function": true}`: a function that only the server knows. |
| `amount` | The argument that holds what a call spends, null, or `{"function": true}`. |
| `hint` | False: the owner does not want the text for an agent that reads. |
| `listed` | The tool, as the guarded server lists it. |
| `defaults` | What an argument counts with when a call leaves it out. |

## instructions

`text` is what the server adds to its instructions, for the name its callers sign
for (`target`) and the `roots` it trusts. It has at most `maxInstructions`
characters. A name or a root that cannot be shown as it is, or that does not fit,
is left out.
