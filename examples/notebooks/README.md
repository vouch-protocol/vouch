# Lessons

Short notebooks you can run from top to bottom. Each one uses throwaway keys in a temporary folder, so it never touches your real `~/.vouch` folder.

| Lesson | What you do |
|---|---|
| [01-first-guarded-server.ipynb](01-first-guarded-server.ipynb) | Start a guarded MCP server with a policy (a JSON file, or `Rules` in Python), call a tool in one line with an `AgentIdentity` and see it allowed, see an unsigned or wrong call refused, then give a helper agent a smaller permission and see it stay inside it. |
| [02-one-prompt-twenty-helpers.ipynb](02-one-prompt-twenty-helpers.ipynb) | Give an agent one prompt and sign one job card. The agent makes 20 helpers with `lead.helper(actions=[...])`, each signs its calls with `helper.sign_call(...)`, and three guards check them with `guard.check_call(...)` against one shared count at a real `vouch vitals` service. 100 lookups try to get through a limit of 20, one email goes out of 20, a deploy waits for your yes, a copied key is refused, a quiet helper stops alone, and one stop ends the whole team. Needs the `vitals` extra. |

To run one:

```bash
pip install "vouch-protocol[mcp]>=4.5.0" jupyter
jupyter notebook 01-first-guarded-server.ipynb
```

The lessons need Vouch Protocol 4.5.0 or newer, and work with MCP 1.x and MCP 2.x, on Python 3.10 or newer.
