# vouch-crewai (retired)

This package is retired. Its code now ships in the main Vouch Protocol package.

Install the extra instead:

```bash
pip install "vouch-protocol[crewai]"
```

and import from `vouch.integrations.crewai`.

This last release of `vouch-crewai` contains no code: it depends on `vouch-protocol[crewai]`, and importing `vouch_crewai` raises an `ImportError` that names the new import path. No further releases follow.
