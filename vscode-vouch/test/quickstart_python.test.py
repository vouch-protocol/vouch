"""Runs the Python quickstart embedded in src/extension.ts and the snippet in
snippets/python.json. Use: PYTHONPATH=<repo root> python3 vscode-vouch/test/quickstart_python.test.py"""
import json
import os
import pathlib
import re
import subprocess
import sys

root = pathlib.Path(__file__).resolve().parent.parent
ts = (root / "src" / "extension.ts").read_text()
code = re.search(r"const QUICKSTART_PYTHON = `(.*?)`;", ts, re.S).group(1)
assert "check_vouch(" not in code
subprocess.run([sys.executable, "-c", code], check=True, env={**os.environ})

snip = json.loads((root / "snippets" / "python.json").read_text())
body = "\n".join(snip["Vouch: local-first sign + verify quickstart"]["body"])
body = re.sub(r"\$\{\d:([^}]*)\}", r"\1", body).replace("$0", "")
subprocess.run([sys.executable, "-c", body], check=True, env={**os.environ})
print("vscode quickstart tests: all passed")
