"""
Every Python block in ``docs/guides/sdk-python.md`` runs as written.

Each block runs in its own process, in a temporary folder that is also its
home folder, so nothing it saves lands in the repository. The did:webvh block
reads the reader's own files, so it is only checked for the names it imports.
"""

import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
GUIDE = ROOT / "docs" / "guides" / "sdk-python.md"
BLOCKS = re.findall(r"```python\n(.*?)```", GUIDE.read_text(encoding="utf-8"), re.S)
READS_OWN_FILES = "did.jsonl"


def _needs(block):
    if "vouch.guard.mcp" in block:
        pytest.importorskip("mcp")


@pytest.mark.parametrize("index", range(len(BLOCKS)))
def test_each_guide_block_runs(index, tmp_path):
    block = BLOCKS[index]
    _needs(block)
    if READS_OWN_FILES in block:
        block = "\n".join(
            line for line in block.splitlines() if line.startswith(("from ", "import "))
        )
    env = dict(os.environ)
    env["HOME"] = str(tmp_path)
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    env.pop("VOUCH_KEY", None)
    env.pop("VOUCH_POLICY", None)
    completed = subprocess.run(
        [sys.executable, "-c", block],
        cwd=str(tmp_path),
        env=env,
        capture_output=True,
        text=True,
        timeout=180,
    )
    assert completed.returncode == 0, completed.stderr[-2000:]


def test_the_guide_has_its_blocks():
    assert len(BLOCKS) >= 18
