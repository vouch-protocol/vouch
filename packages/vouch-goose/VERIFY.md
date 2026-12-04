# vouch-goose (retired): your verification checklist

This package is retired. Its code now ships in the main Vouch Protocol package as the
`goose` extra, and its tests moved into the main suite (`tests/test_integration_goose_smoke.py`).

## 1. Clean install of the replacement

```bash
python -m venv /tmp/vouch-goose-test && source /tmp/vouch-goose-test/bin/activate
pip install "vouch-protocol[goose]"
python -c "import vouch.integrations.goose"
```

Expect: the import succeeds.

## 2. The retired package

```bash
pip install packages/vouch-goose
python -c "import vouch_goose"
```

Expect: the install pulls in `vouch-protocol[goose]`, and the import raises an `ImportError`
that names the extra and the new import path. The package holds no code.

## 3. Smoke tests

```bash
pip install pytest
pytest tests/test_integration_goose_smoke.py -q
```

## 4. Build

```bash
pip install build && python -m build packages/vouch-goose
unzip -l packages/vouch-goose/dist/*.whl   # confirm only the stub module is packaged
```
