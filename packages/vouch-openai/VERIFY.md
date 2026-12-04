# vouch-openai (retired): your verification checklist

This package is retired. Its code now ships in the main Vouch Protocol package as the
`openai` extra, and its tests moved into the main suite (`tests/test_integration_openai_smoke.py`).

## 1. Clean install of the replacement

```bash
python -m venv /tmp/vouch-openai-test && source /tmp/vouch-openai-test/bin/activate
pip install "vouch-protocol[openai]"
python -c "import vouch.integrations.openai"
```

Expect: the import succeeds.

## 2. The retired package

```bash
pip install packages/vouch-openai
python -c "import vouch_openai"
```

Expect: the install pulls in `vouch-protocol[openai]`, and the import raises an `ImportError`
that names the extra and the new import path. The package holds no code.

## 3. Smoke tests

```bash
pip install pytest
pytest tests/test_integration_openai_smoke.py -q
```

## 4. Build

```bash
pip install build && python -m build packages/vouch-openai
unzip -l packages/vouch-openai/dist/*.whl   # confirm only the stub module is packaged
```
