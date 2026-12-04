# vouch-crewai (retired): your verification checklist

This package is retired. Its code now ships in the main Vouch Protocol package as the
`crewai` extra, and its tests moved into the main suite (`tests/test_integration_crewai_smoke.py`).

## 1. Clean install of the replacement

```bash
python -m venv /tmp/vouch-crewai-test && source /tmp/vouch-crewai-test/bin/activate
pip install "vouch-protocol[crewai]"
python -c "import vouch.integrations.crewai"
```

Expect: the import succeeds.

## 2. The retired package

```bash
pip install packages/vouch-crewai
python -c "import vouch_crewai"
```

Expect: the install pulls in `vouch-protocol[crewai]`, and the import raises an `ImportError`
that names the extra and the new import path. The package holds no code.

## 3. Smoke tests

```bash
pip install pytest
pytest tests/test_integration_crewai_smoke.py -q
```

## 4. Build

```bash
pip install build && python -m build packages/vouch-crewai
unzip -l packages/vouch-crewai/dist/*.whl   # confirm only the stub module is packaged
```
