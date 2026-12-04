# vouch-langgraph (retired): your verification checklist

This package is retired. Its code now ships in the main Vouch Protocol package as the
`langgraph` extra, and its tests moved into the main suite (`tests/test_integration_langgraph_smoke.py`).

## 1. Clean install of the replacement

```bash
python -m venv /tmp/vouch-langgraph-test && source /tmp/vouch-langgraph-test/bin/activate
pip install "vouch-protocol[langgraph]"
python -c "import vouch.integrations.langgraph"
```

Expect: the import succeeds.

## 2. The retired package

```bash
pip install packages/vouch-langgraph
python -c "import vouch_langgraph"
```

Expect: the install pulls in `vouch-protocol[langgraph]`, and the import raises an `ImportError`
that names the extra and the new import path. The package holds no code.

## 3. Smoke tests

```bash
pip install pytest
pytest tests/test_integration_langgraph_smoke.py -q
```

## 4. Build

```bash
pip install build && python -m build packages/vouch-langgraph
unzip -l packages/vouch-langgraph/dist/*.whl   # confirm only the stub module is packaged
```
