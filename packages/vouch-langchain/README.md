# vouch-langchain (retired)

This package is retired. Its code now ships in the main Vouch Protocol package.

Install the extra instead:

```bash
pip install "vouch-protocol[langchain]"
```

and import from `vouch.integrations.langchain`.

This last release of `vouch-langchain` contains no code: it depends on `vouch-protocol[langchain]`, and importing `vouch_langchain` raises an `ImportError` that names the new import path. No further releases follow.
