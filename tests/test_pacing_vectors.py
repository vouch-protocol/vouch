"""The shared census and commitment vectors stay true to Python.

Every SDK plays test-vectors/pacing/vector.json. This fails when a change in
Python is not written back to the file.
"""

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_the_shared_pacing_vectors_are_current():
    done = subprocess.run(
        [sys.executable, str(ROOT / "test-vectors" / "pacing" / "generate.py"), "--check"],
        capture_output=True,
        text=True,
        env={"PYTHONPATH": str(ROOT), "PATH": "/usr/bin:/bin"},
    )
    assert done.returncode == 0, done.stdout + done.stderr
