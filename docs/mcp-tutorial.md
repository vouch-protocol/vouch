# MCP and Vouch Protocol: where to start

There are two sides to MCP and Vouch Protocol, and each has its own short guide.

## Protect your MCP server

Your server checks every call before a tool runs: who signed it, and whether your rules allow it.

Start with [the first lesson](./lessons/first-protected-mcp-server.md). In about ten minutes you install Vouch Protocol, make an identity, write the rules with one command, and run a server with two tools. You see an unsigned call refused, a signed read allowed, a signed delete refused, and a helper agent kept inside the smaller permission you gave it. It also runs as [a notebook in Colab](https://colab.research.google.com/github/vouch-protocol/vouch/blob/main/docs/lessons/first-protected-mcp-server.ipynb).

The install line for a server is:

```bash
pip install "vouch-protocol[mcp]"
```

`[mcp]` is an optional part of the package, called an extra. It also installs the MCP software a server needs. Keep the quotes.

## Let your AI assistant sign

Your AI assistant (Codex, Claude Code, Claude Desktop, Cursor) signs each action it takes, with an identity on your machine. The built-in signer server does this:

```bash
pip install "vouch-protocol[mcp-signer]"
vouch init -y
vouch policy init --signer --action read,send_email
```

The last command writes the rules: the signer signs those two actions and nothing else. It prints the line that adds the server to Codex and the line for Claude Code. The [MCP Quickstart](./mcp-quickstart.md) walks through it and lists every tool.

To let your AI assistant call an MCP server that is already protected (such as one for your files or GitHub), one command does it: `VOUCH_GRANT=grant.json vouch connect https://tools.example.org/mcp`.

## More

- [A protected MCP server](https://vouch-protocol.org/help/#protected-mcp-server): the full guide for the server side.
- [`examples/mcp_trust_lifecycle.py`](../examples/mcp_trust_lifecycle.py): one task walked through the signer's tools in order.
- [MCP Specification](https://modelcontextprotocol.io)
