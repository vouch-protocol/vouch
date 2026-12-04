# vouch-langgraph (retired)

This package is retired. Its code now ships in the main Vouch Protocol package.

Install the extra instead:

```bash
pip install "vouch-protocol[langgraph]"
```

and import from `vouch.integrations.langgraph`.

This last release of `vouch-langgraph` contains no code: it depends on `vouch-protocol[langgraph]`, and importing `vouch_langgraph` raises an `ImportError` that names the new import path. No further releases follow.
