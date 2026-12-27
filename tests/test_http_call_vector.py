"""The shared HTTP guard cases are what the Python guard answers today."""

import subprocess
import sys
from pathlib import Path

GENERATE = Path(__file__).resolve().parents[1] / "test-vectors" / "http-call" / "generate.py"


def test_vector_is_up_to_date():
    done = subprocess.run(
        [sys.executable, str(GENERATE), "--check"], capture_output=True, text=True, check=False
    )
    assert done.returncode == 0, done.stdout + done.stderr
