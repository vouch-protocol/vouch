"""
The notebook lessons in examples/notebooks run as written.

Each notebook is read as plain JSON (no nbformat needed). Its code cells run
in order in a fresh process, the way Jupyter runs them: one namespace, one
event loop, and ``await`` allowed at the top of a cell. The process gets a
temporary home folder and VOUCH_DIR, and the admin folder is pointed at a
missing path, so no lesson reads or writes real keys or settings.

A lesson that guards an MCP server runs on whichever MCP SDK is installed:
1.x, or 2.x on Python 3.11 and newer.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List

import pytest

REPO = Path(__file__).resolve().parent.parent
NOTEBOOKS = REPO / "examples" / "notebooks"
FIRST_LESSON = NOTEBOOKS / "01-first-guarded-server.ipynb"

#: Runs the code cells of the notebook named in argv[1], in order, as Jupyter
#: does. Written to a file and run in its own process.
RUNNER = r"""
import ast
import asyncio
import json
import os
import sys

import vouch._person

# Never read the computer's real admin folder.
vouch._person.ADMIN_FOLDER = os.path.join(os.environ["HOME"], "no-admin-folder")

notebook = json.load(open(sys.argv[1], encoding="utf-8"))
namespace = {"__name__": "__main__"}
loop = asyncio.new_event_loop()
asyncio.set_event_loop(loop)
for number, cell in enumerate(notebook["cells"]):
    if cell["cell_type"] != "code":
        continue
    source = "".join(cell["source"])
    code = compile(source, f"<cell {number}>", "exec", flags=ast.PyCF_ALLOW_TOP_LEVEL_AWAIT)
    result = eval(code, namespace)
    if asyncio.iscoroutine(result):
        loop.run_until_complete(result)
    sys.stdout.flush()
loop.close()
"""


def _notebooks() -> List[Path]:
    return sorted(NOTEBOOKS.glob("*.ipynb"))


def _load(path: Path) -> Dict[str, Any]:
    return json.loads(path.read_text(encoding="utf-8"))


def _run(path: Path, tmp_path: Path) -> List[str]:
    home = tmp_path / "home"
    home.mkdir()
    runner = tmp_path / "run_notebook.py"
    runner.write_text(RUNNER, encoding="utf-8")
    env = {k: v for k, v in os.environ.items() if not k.startswith("VOUCH_")}
    env.update(
        HOME=str(home),
        USERPROFILE=str(home),
        VOUCH_DIR=str(home / ".vouch"),
        TMPDIR=str(tmp_path),
        PYTHONPATH=str(REPO),
        PYTHONIOENCODING="utf-8",
    )
    result = subprocess.run(
        [sys.executable, str(runner), str(path)],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=300,
        stdin=subprocess.DEVNULL,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    return result.stdout.splitlines()


def test_there_is_a_first_lesson():
    assert FIRST_LESSON in _notebooks()


@pytest.mark.parametrize("path", _notebooks(), ids=lambda p: p.name)
def test_a_lesson_is_a_notebook_with_its_outputs_cleared(path):
    notebook = _load(path)
    assert notebook["nbformat"] == 4
    assert notebook["metadata"]["kernelspec"]["name"] == "python3"
    ids = [cell.get("id") for cell in notebook["cells"]]
    assert len(set(ids)) == len(ids)
    code = [cell for cell in notebook["cells"] if cell["cell_type"] == "code"]
    assert code, "a lesson has code to run"
    for cell in code:
        assert cell["outputs"] == [] and cell["execution_count"] is None
    text = "".join("".join(cell["source"]) for cell in notebook["cells"])
    # The house style: no long dashes.
    assert "\u2014" not in text
    # A lesson never names the computer's admin folder.
    assert "/etc/vouch" not in text


def test_the_first_lesson_teaches_the_new_name_and_runs_in_a_throwaway_folder():
    source = "".join("".join(cell["source"]) for cell in _load(FIRST_LESSON)["cells"])
    assert "from vouch import AgentIdentity" in source
    assert "`Agent` is the same class" in source
    assert 'os.environ["VOUCH_DIR"]' in source
    assert "tempfile.mkdtemp" in source
    assert "shutil.rmtree(lesson_folder" in source


def test_the_first_lesson_allows_and_refuses_what_it_says(tmp_path):
    pytest.importorskip("mcp", reason="the MCP SDK is not installed")
    out = _run(FIRST_LESSON, tmp_path)
    # Every outcome line, in order.
    outcomes = [
        line for line in out if line.startswith(("allowed:", "refused:", "refused before sending:"))
    ]
    assert outcomes == [
        "allowed: customer 1: Ada Lovelace",
        "refused: no credential",
        "refused: credential does not match request",
        "allowed: customer 1: Ada Lovelace",
        "refused: credential already used",
        "allowed: customer 7: Ada Lovelace",
        "refused before sending: Delegation violates resource-narrowing rule: child "
        "resource 'customer/8' is not a sub-resource of parent 'customer/7'",
        "refused: untrusted issuer",
    ], "\n".join(out)
    # The lesson worked in its own folder under the temporary one, and removed it.
    folder = next(line for line in out if line.startswith("lesson folder: "))
    lesson = Path(folder[len("lesson folder: ") :])
    assert lesson.parent == tmp_path and not lesson.exists()
    assert out[-1] == "lesson folder removed"
    # Nothing was written to the home folder.
    assert not any((tmp_path / "home").iterdir())
