"""The shared pacing vectors stay true to Python.

Every SDK plays the JSON files in test-vectors/pacing. This fails when a change
in Python is not written back to a file.
"""

import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
VECTORS = ROOT / "test-vectors" / "pacing"
# released_5_0_0.json holds what the published 5.0.0 made, so it never changes.
GENERATORS = sorted(
    path
    for path in [VECTORS / "generate.py", *VECTORS.glob("gen_*.py")]
    if path.name != "gen_released.py"
)


@pytest.mark.parametrize("generator", GENERATORS, ids=lambda path: path.stem)
def test_the_shared_pacing_vectors_are_current(generator):
    done = subprocess.run(
        [sys.executable, str(generator), "--check"],
        capture_output=True,
        text=True,
        env={"PYTHONPATH": str(ROOT), "PATH": "/usr/bin:/bin"},
    )
    assert done.returncode == 0, done.stdout + done.stderr
