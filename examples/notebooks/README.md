# Lessons

Short notebooks you can run from top to bottom. Each one uses throwaway keys in a temporary folder, so it never touches your real `~/.vouch` folder.

| Lesson | What you do |
|---|---|
| [01-first-guarded-server.ipynb](01-first-guarded-server.ipynb) | Start a guarded MCP server with a policy (a JSON file, or `Rules` in Python), call a tool in one line with an `AgentIdentity` and see it allowed, see an unsigned or wrong call refused, then give a helper agent a smaller permission and see it stay inside it. |

To run one:

```bash
pip install "vouch-protocol[mcp]>=4.5.0" jupyter
jupyter notebook 01-first-guarded-server.ipynb
```

The lessons need Vouch Protocol 4.5.0 or newer, and work with MCP 1.x and MCP 2.x, on Python 3.10 or newer.
