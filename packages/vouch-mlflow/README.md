# vouch-mlflow (retired)

This package is retired. Its code now ships in the main Vouch Protocol package.

Install the extra instead:

```bash
pip install "vouch-protocol[mlflow]"
```

and import from `vouch.integrations.mlflow`.

This last release of `vouch-mlflow` contains no code: it depends on `vouch-protocol[mlflow]`, and importing `vouch_mlflow` raises an `ImportError` that names the new import path. No further releases follow.
