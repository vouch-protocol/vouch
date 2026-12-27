"""
The Python samples on the website, checked against the code.

Every name a sample imports from Vouch Protocol has to exist, and the samples
that need nothing else (no saved identity, server or network) are run as
written, each with a temporary home folder.
"""

from __future__ import annotations

import ast
import importlib
import os
import re
import subprocess
import sys
import textwrap
from pathlib import Path
from typing import List, Tuple

import pytest

REPO = Path(__file__).resolve().parent.parent
APP = REPO / "website" / "src" / "app"

#: Files with ```python blocks in their text.
FENCED = ["concepts/concepts-data.ts", "help/help-data.ts", "faq/faq-data.ts"]

#: (file, text only that sample holds) for the samples that run on their own.
RUNNABLE = [
    ("concepts/concepts-data.ts", "someone_else = "),
    ("concepts/concepts-data.ts", "# the vitals service has an identity of its own"),
    ("concepts/concepts-data.ts", "# the agent: a DID and its private key"),
    ("onboard/onboard-data.ts", "company, agent, worker = "),
]


def _unescape(text: str) -> str:
    return text.replace("\\`", "`").replace("\\${", "${")


def _samples(name: str) -> List[str]:
    path = APP / name
    if not path.exists():
        pytest.skip("website sources are not part of this checkout")
    raw = path.read_text(encoding="utf-8")
    found = re.findall(r"```python\n(.*?)```", _unescape(raw), re.S)
    previews = re.findall(r"previewLanguage: 'python',\s*preview: `((?:\\.|[^`\\])*)`", raw)
    found += [_unescape(code).replace("\\\\", "\\") for code in previews]
    return [textwrap.dedent(code) for code in found]


def _vouch_imports(code: str) -> List[Tuple[str, str]]:
    try:
        tree = ast.parse(code)
    except SyntaxError:  # a fragment that uses `await` at the top
        tree = ast.parse("async def _sample():\n" + textwrap.indent(code, "    "))
    return [
        (node.module, alias.name)
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom) and (node.module or "").split(".")[0] == "vouch"
        for alias in node.names
    ]


@pytest.mark.parametrize("name", FENCED + ["onboard/onboard-data.ts"])
def test_imported_names_exist(name: str) -> None:
    missing = []
    for code in _samples(name):
        for module, wanted in _vouch_imports(code):
            try:
                if not hasattr(importlib.import_module(module), wanted):
                    importlib.import_module(f"{module}.{wanted}")
            except ModuleNotFoundError as error:
                # A framework the sample is written for may not be installed.
                if (error.name or "").split(".")[0] == "vouch":
                    missing.append(f"{module}.{wanted}")
    assert not missing


@pytest.mark.parametrize("name,marker", RUNNABLE)
def test_sample_runs(name: str, marker: str, tmp_path: Path) -> None:
    code = next(sample for sample in _samples(name) if marker in sample)
    env = {k: v for k, v in os.environ.items() if not k.startswith("VOUCH_")}
    env.update(
        HOME=str(tmp_path),
        USERPROFILE=str(tmp_path),
        PYTHONPATH=str(REPO),
        PYTHON_KEYRING_BACKEND="keyring.backends.null.Keyring",
    )
    result = subprocess.run(
        [sys.executable, "-c", code],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, result.stderr
