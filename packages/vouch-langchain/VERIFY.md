# vouch-langchain (retired): your verification checklist

This package is retired. Its code now ships in the main Vouch Protocol package as the
`langchain` extra, and its tests moved into the main suite (`tests/test_integration_langchain_smoke.py`).

## 1. Clean install of the replacement

```bash
python -m venv /tmp/vouch-langchain-test && source /tmp/vouch-langchain-test/bin/activate
pip install "vouch-protocol[langchain]"
python -c "import vouch.integrations.langchain"
```

Expect: the import succeeds.

## 2. The retired package

```bash
pip install packages/vouch-langchain
python -c "import vouch_langchain"
```

Expect: the install pulls in `vouch-protocol[langchain]`, and the import raises an `ImportError`
that names the extra and the new import path. The package holds no code.

## 3. Smoke tests

```bash
pip install pytest
pytest tests/test_integration_langchain_smoke.py -q
```

## 4. Build

```bash
pip install build && python -m build packages/vouch-langchain
unzip -l packages/vouch-langchain/dist/*.whl   # confirm only the stub module is packaged
```
