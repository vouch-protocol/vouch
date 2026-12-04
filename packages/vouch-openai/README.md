# vouch-openai (retired)

This package is retired. Its code now ships in the main Vouch Protocol package.

Install the extra instead:

```bash
pip install "vouch-protocol[openai]"
```

and import from `vouch.integrations.openai (signing) and vouch.guard.openai (checking)`.

This last release of `vouch-openai` contains no code: it depends on `vouch-protocol[openai]`, and importing `vouch_openai` raises an `ImportError` that names the new import path. No further releases follow.
