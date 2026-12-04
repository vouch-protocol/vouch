# vouch-a2a (retired): your verification checklist

This package is retired. Its code now ships in the main Vouch Protocol package as the
`a2a` extra, and its tests moved into the main suite (`tests/test_integration_a2a_smoke.py`).

## 1. Clean install of the replacement

```bash
python -m venv /tmp/vouch-a2a-test && source /tmp/vouch-a2a-test/bin/activate
pip install "vouch-protocol[a2a]"
python -c "import vouch.integrations.a2a"
```

Expect: the import succeeds.

## 2. The retired package

```bash
pip install packages/vouch-a2a
python -c "import vouch_a2a"
```

Expect: the install pulls in `vouch-protocol[a2a]`, and the import raises an `ImportError`
that names the extra and the new import path. The package holds no code.

## 3. Smoke tests

```bash
pip install pytest
pytest tests/test_integration_a2a_smoke.py -q
```

## 4. Build

```bash
pip install build && python -m build packages/vouch-a2a
unzip -l packages/vouch-a2a/dist/*.whl   # confirm only the stub module is packaged
```
