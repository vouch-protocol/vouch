# vouch-mlflow (retired): your verification checklist

This package is retired. Its code now ships in the main Vouch Protocol package as the
`mlflow` extra, and its tests moved into the main suite (`tests/test_integration_mlflow_smoke.py`).

## 1. Clean install of the replacement

```bash
python -m venv /tmp/vouch-mlflow-test && source /tmp/vouch-mlflow-test/bin/activate
pip install "vouch-protocol[mlflow]"
python -c "import vouch.integrations.mlflow"
```

Expect: the import succeeds.

## 2. The retired package

```bash
pip install packages/vouch-mlflow
python -c "import vouch_mlflow"
```

Expect: the install pulls in `vouch-protocol[mlflow]`, and the import raises an `ImportError`
that names the extra and the new import path. The package holds no code.

## 3. Smoke tests

```bash
pip install pytest
pytest tests/test_integration_mlflow_smoke.py -q
```

## 4. Build

```bash
pip install build && python -m build packages/vouch-mlflow
unzip -l packages/vouch-mlflow/dist/*.whl   # confirm only the stub module is packaged
```
