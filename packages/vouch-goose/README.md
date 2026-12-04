# vouch-goose (retired)

This package is retired. Its code now ships in the main Vouch Protocol package.

Install the extra instead:

```bash
pip install "vouch-protocol[goose]"
```

and import from `vouch.integrations.goose`.

This last release of `vouch-goose` contains no code: it depends on `vouch-protocol[goose]`, and importing `vouch_goose` raises an `ImportError` that names the new import path. No further releases follow.
