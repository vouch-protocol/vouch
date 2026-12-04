# vouch-a2a (retired)

This package is retired. Its code now ships in the main Vouch Protocol package.

Install the extra instead:

```bash
pip install "vouch-protocol[a2a]"
```

and import from `vouch.integrations.a2a (signing) and vouch.guard.a2a (checking)`.

This last release of `vouch-a2a` contains no code: it depends on `vouch-protocol[a2a]`, and importing `vouch_a2a` raises an `ImportError` that names the new import path. No further releases follow.
