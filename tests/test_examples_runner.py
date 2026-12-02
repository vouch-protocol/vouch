"""
``examples/run_all.sh``: an example that stops only because an optional module
is not installed is reported as skipped, with the module's name; any other
failure still fails the run, and VOUCH_EXAMPLES_STRICT=1 counts the missing
module as a failure too.

The script is copied into a temporary examples folder with a few small
scripts, so the test runs in a second.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Dict

import pytest

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "examples" / "run_all.sh"

SCRIPTS: Dict[str, str] = {
    "ok.py": "import vouch\nprint('fine')\n",
    "optional_dep.py": "import vouch\nimport not_installed_optional_pkg_xyz\n",
    "optional_submodule.py": "import not_installed_optional_pkg_xyz.sub\n",
    "optional_wrapped.py": (
        "try:\n"
        "    import not_installed_media_lib_xyz\n"
        "except ModuleNotFoundError as e:\n"
        "    raise ImportError('this example needs the media extra') from e\n"
    ),
}


@pytest.fixture
def examples(tmp_path):
    if shutil.which("bash") is None or shutil.which("timeout") is None:
        pytest.skip("needs bash and timeout")
    folder = tmp_path / "examples"
    folder.mkdir()
    shutil.copy(SCRIPT, folder / "run_all.sh")
    for name, body in SCRIPTS.items():
        (folder / name).write_text(body)
    return folder


def _run(folder: Path, **extra: str) -> subprocess.CompletedProcess:
    env = {k: v for k, v in os.environ.items() if k != "VOUCH_EXAMPLES_STRICT"}
    env["PYTHON"] = sys.executable
    env["PYTHONPATH"] = str(REPO)
    env.update(extra)
    return subprocess.run(
        ["bash", str(folder / "run_all.sh")],
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )


def test_missing_optional_modules_are_skipped_by_name(examples):
    result = _run(examples)
    out = result.stdout
    assert result.returncode == 0, out + result.stderr
    assert "PASS  ok.py" in out
    assert "SKIP  optional_dep.py (needs the optional module not_installed_optional_pkg_xyz)" in out
    assert (
        "SKIP  optional_submodule.py (needs the optional module not_installed_optional_pkg_xyz)"
        in out
    )
    assert (
        "SKIP  optional_wrapped.py (needs the optional module not_installed_media_lib_xyz)" in out
    )
    assert "examples: 1 passed, 0 failed, 3 skipped" in out


def test_strict_mode_fails_on_a_missing_module(examples):
    result = _run(examples, VOUCH_EXAMPLES_STRICT="1")
    assert result.returncode == 1
    assert "FAIL  optional_dep.py (exit code 1)" in result.stdout
    assert "examples: 1 passed, 3 failed, 0 skipped" in result.stdout


@pytest.mark.parametrize(
    "body",
    [
        # A name the package does not have: a real API mismatch.
        "from vouch import name_that_does_not_exist_xyz\n",
        # A module of the package itself that is missing.
        "import vouch.module_that_does_not_exist_xyz\n",
        # Any other error.
        "raise RuntimeError('broken')\n",
    ],
    ids=["cannot-import-name", "missing-vouch-module", "runtime-error"],
)
def test_other_failures_still_fail(examples, body):
    (examples / "broken.py").write_text(body)
    result = _run(examples)
    assert result.returncode == 1
    assert "FAIL  broken.py (exit code 1)" in result.stdout
    assert "failed: broken.py" in result.stdout
