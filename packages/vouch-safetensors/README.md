# vouch-safetensors (retired)

This package is retired. Its code now ships in the main Vouch Protocol package.

Install the extra instead:

```bash
pip install "vouch-protocol[safetensors]"
```

and import from `vouch.integrations.safetensors`.

This last release of `vouch-safetensors` contains no code: it depends on `vouch-protocol[safetensors]`, and importing `vouch_safetensors` raises an `ImportError` that names the new import path. No further releases follow.
