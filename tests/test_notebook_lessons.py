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


def _execute(path: Path, tmp_path: Path) -> "subprocess.CompletedProcess[str]":
    """Run the notebook's code cells in a fresh process; return what happened."""
    home = tmp_path / "home"
    home.mkdir()
    runner = tmp_path / "run_notebook.py"
    runner.write_text(RUNNER, encoding="utf-8")
    env = {
        k: v for k, v in os.environ.items() if not (k.startswith("VOUCH_") and k != "VOUCH_VAULT")
    }
    env.update(
        HOME=str(home),
        USERPROFILE=str(home),
        VOUCH_DIR=str(home / ".vouch"),
        TMPDIR=str(tmp_path),
        PYTHONPATH=str(REPO),
        PYTHONIOENCODING="utf-8",
    )
    return subprocess.run(
        [sys.executable, str(runner), str(path)],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=300,
        stdin=subprocess.DEVNULL,
    )


def _run(path: Path, tmp_path: Path) -> List[str]:
    result = _execute(path, tmp_path)
    assert result.returncode == 0, result.stdout + result.stderr
    return result.stdout.splitlines()


def _cells(path: Path) -> Dict[str, Dict[str, Any]]:
    return {cell["id"]: cell for cell in _load(path)["cells"]}


def _code_cell(cell_id: str, source: str) -> Dict[str, Any]:
    return {
        "cell_type": "code",
        "execution_count": None,
        "id": cell_id,
        "metadata": {},
        "outputs": [],
        "source": source,
    }


def _write_notebook(folder: Path, cells: List[Dict[str, Any]]) -> Path:
    """A copy of the first lesson's notebook with these cells, in ``folder``."""
    notebook = _load(FIRST_LESSON)
    notebook["cells"] = cells
    out = folder / "lesson-copy.ipynb"
    out.write_text(json.dumps(notebook), encoding="utf-8")
    return out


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


def test_the_first_lesson_runs_in_a_throwaway_folder():
    source = "".join("".join(cell["source"]) for cell in _load(FIRST_LESSON)["cells"])
    # It shows the one-line call and the rules in Python.
    assert "await assistant.call(client, " in source
    assert "await helper.call(client, " in source
    assert "from vouch.policy import Rules" in source
    assert "from vouch import AgentIdentity" in source
    assert "`Agent`" not in source
    assert 'os.environ["VOUCH_DIR"]' in source
    # The folder removes itself, even when a cell fails before the last one.
    assert "tempfile.TemporaryDirectory(" in source
    assert "lesson.cleanup()" in source
    # Whoever installs the lesson gets a version that has AgentIdentity.
    assert 'pip install "vouch-protocol[mcp]>=4.5.0"' in source
    readme = (NOTEBOOKS / "README.md").read_text(encoding="utf-8")
    assert 'pip install "vouch-protocol[mcp]>=4.5.0"' in readme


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
        "refused before sending: read_customer was not sent: it cannot be signed under the "
        "grant (Delegation violates resource-narrowing rule: child resource 'customer/8' is "
        "not a sub-resource of parent 'customer/7'. You asked to sign for 'customer/8', and "
        "the grant you sign under covers only 'customer/7'. Sign for a resource inside the "
        "grant, or ask whoever gave you the grant for a wider one)",
        # The policy lists the helper's keys, so it is known, and a call of
        # its own still needs a grant from the AI assistant.
        "refused: credential did not verify",
    ], "\n".join(out)
    # The rules written in Python are the policy file's rules.
    assert "the same rules as the file: True" in out
    # The lesson worked in its own folder under the temporary one, and removed it.
    folder = next(line for line in out if line.startswith("lesson folder: "))
    lesson = Path(folder[len("lesson folder: ") :])
    assert lesson.parent == tmp_path and not lesson.exists()
    assert out[-1] == "lesson folder removed"
    # Nothing was written to the home folder.
    assert not any((tmp_path / "home").iterdir())


def test_a_lesson_that_stops_part_way_leaves_no_folder_behind(tmp_path):
    pytest.importorskip("mcp", reason="the MCP SDK is not installed")
    # The lesson as written, with a cell that fails after the first signed
    # call, so the clean-up cell at the end never runs.
    cells = []
    for cell in _load(FIRST_LESSON)["cells"]:
        cells.append(cell)
        if cell["id"] == "lesson-01-11":
            cells.append(_code_cell("fails", 'raise RuntimeError("a cell failed on the way")'))
    work = tmp_path / "work"
    work.mkdir()
    result = _execute(_write_notebook(work, cells), tmp_path)
    assert result.returncode != 0
    assert "a cell failed on the way" in result.stderr
    out = result.stdout.splitlines()
    assert "allowed: customer 1: Ada Lovelace" in out, result.stdout + result.stderr
    assert "lesson folder removed" not in out
    folder = next(line for line in out if line.startswith("lesson folder: "))
    lesson = Path(folder[len("lesson folder: ") :])
    assert lesson.parent == tmp_path
    # The folder was made, and it is gone even so.
    assert not lesson.exists()
    assert list(tmp_path.glob("vouch-lesson-*")) == []


def test_the_call_helper_shows_any_error_text_it_cannot_read(tmp_path):
    # The helper reads a refusal's reason from the guard's JSON. Any other
    # error text (not JSON, JSON with no reason, JSON that is not an object)
    # is printed as it is, and the lesson goes on.
    cells = _cells(FIRST_LESSON)
    fake = """
import types


def answers(text):
    @contextlib.asynccontextmanager
    async def fake_connect(_server):
        class Client:
            async def call_tool(self, tool, arguments, meta=None):
                part = types.SimpleNamespace(text=text)
                return types.SimpleNamespace(isError=True, content=[part])

        yield Client()

    return fake_connect


server = None
for text in ['{"reason": "no credential"}', "not JSON", '{"error": "x"}', '["a"]', "null"]:
    connect = answers(text)
    await send("read_customer", {"number": 1})
"""
    notebook = _write_notebook(
        tmp_path,
        [
            cells["lesson-01-03"],
            cells["lesson-01-09"],
            _code_cell("fake", fake),
            cells["lesson-01-21"],
        ],
    )
    out = _run(notebook, tmp_path)
    assert [line for line in out if line.startswith("refused:")] == [
        "refused: no credential",
        "refused: not JSON",
        'refused: {"error": "x"}',
        'refused: ["a"]',
        "refused: null",
    ], "\n".join(out)
    assert out[-1] == "lesson folder removed"
