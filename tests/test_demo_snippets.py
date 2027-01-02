"""Every "Try it yourself" snippet on the demos pages runs.

The website shows each file in examples/demos/ under the demo of the same name.
Each example checks its own results (Python with assert, shell with set -e and
explicit tests), so a non-zero exit means the snippet on the site is broken.
"""

import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "examples" / "demos"
SCRIPTS = sorted(p.name for p in EXAMPLES.iterdir() if p.suffix in (".py", ".sh"))


def _env(tmp_path: Path) -> dict:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(ROOT) + os.pathsep + env.get("PYTHONPATH", "")
    env["HOME"] = str(tmp_path)
    env["VOUCH_DIR"] = str(tmp_path / ".vouch")
    for key in ("VOUCH_KEY", "VOUCH_DID", "VOUCH_KEY_PASSPHRASE", "VOUCH_POLICY"):
        env.pop(key, None)
    # A `vouch` command that runs this checkout, whatever is installed.
    shim = tmp_path / "bin"
    shim.mkdir()
    (shim / "vouch").write_text(f'#!/bin/sh\nexec "{sys.executable}" -m vouch.cli "$@"\n')
    (shim / "vouch").chmod(0o755)
    env["PATH"] = str(shim) + os.pathsep + env.get("PATH", "")
    return env


def test_snippets_file_is_current():
    result = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "gen_demo_snippets.py"), "--check"],
        capture_output=True,
        text=True,
    )
    assert result.returncode == 0, result.stdout


@pytest.mark.skipif(sys.platform == "win32", reason="the shell examples are POSIX shell")
@pytest.mark.parametrize("name", SCRIPTS)
def test_example_runs(name, tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    path = EXAMPLES / name
    cmd = ["bash", "-e", str(path)] if name.endswith(".sh") else [sys.executable, str(path)]
    result = subprocess.run(
        cmd, capture_output=True, text=True, timeout=300, cwd=str(work), env=_env(tmp_path)
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert result.stdout.strip(), "the example printed nothing"


@pytest.mark.skipif(sys.platform == "win32", reason="the shell examples are POSIX shell")
@pytest.mark.parametrize("breaks", ["init", "policy", "sign", "verify"])
def test_the_named_keys_example_stops_when_a_command_fails(breaks, tmp_path):
    """Run as a reader runs it (without ``bash -e``), it says nothing went well
    when a command failed."""
    work, folder = tmp_path / "work", tmp_path / "fake"
    work.mkdir()
    folder.mkdir()
    fake = folder / "vouch"
    fake.write_text(f'#!/bin/sh\n[ "$1" = {breaks} ] && exit 1\necho said\n')
    fake.chmod(0o755)
    env = _env(tmp_path)
    env["PATH"] = f"{folder}{os.pathsep}{env['PATH']}"
    result = subprocess.run(
        ["bash", str(EXAMPLES / "named-keys.sh")],
        capture_output=True,
        text=True,
        timeout=60,
        cwd=str(work),
        env=env,
    )
    assert result.returncode != 0
    assert "accepted" not in result.stdout and ": refused" not in result.stdout


def test_help_guides_name_real_examples():
    """Every {{demo-snippet:<slug>}} in the Help guides has an example behind it."""
    import re

    help_data = (ROOT / "website" / "src" / "app" / "help" / "help-data.ts").read_text()
    slugs = re.findall(r"^\{\{demo-snippet:([a-z0-9-]+)\}\}$", help_data, flags=re.M)
    assert slugs, "no demo snippets found in the Help guides"
    known = {Path(name).stem for name in SCRIPTS}
    assert set(slugs) <= known, sorted(set(slugs) - known)
