# vouch-safetensors (retired): your verification checklist

This package is retired. Its code now ships in the main Vouch Protocol package as the
`safetensors` extra, and its tests moved into the main suite (`tests/test_integration_safetensors_smoke.py`).

## 1. Clean install of the replacement

```bash
python -m venv /tmp/vouch-safetensors-test && source /tmp/vouch-safetensors-test/bin/activate
pip install "vouch-protocol[safetensors]"
python -c "import vouch.integrations.safetensors"
```

Expect: the import succeeds.

## 2. The retired package

```bash
pip install packages/vouch-safetensors
python -c "import vouch_safetensors"
```

Expect: the install pulls in `vouch-protocol[safetensors]`, and the import raises an `ImportError`
that names the extra and the new import path. The package holds no code.

## 3. Smoke tests

```bash
pip install pytest
pytest tests/test_integration_safetensors_smoke.py -q
```

## 4. Build

```bash
pip install build && python -m build packages/vouch-safetensors
unzip -l packages/vouch-safetensors/dist/*.whl   # confirm only the stub module is packaged
```
