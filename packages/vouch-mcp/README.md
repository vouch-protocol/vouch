# vouch-mcp (renamed)

This package is now `vouch-mcp-signer`: the MCP server that signs, for the
agent that holds the key. The new name says which side it is on (the guard for
MCP servers is `vouch.guard.mcp` in Python and
`@vouch-protocol-official/mcp-guard` in TypeScript).

```bash
pip install vouch-mcp-signer
vouch-mcp-signer --policy vouch-policy.json
```

This last release of `vouch-mcp` contains no code: it depends on
`vouch-mcp-signer`, and importing `vouch_mcp` raises an `ImportError` that names
the new import path. No further releases follow.
