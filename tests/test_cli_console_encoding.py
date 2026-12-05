"""The CLI prints on a console whose code page has no emoji (Windows cp1252)."""

import io
import sys

from vouch import cli


def test_a_legacy_code_page_console_does_not_stop_the_cli(monkeypatch):
    raw = io.BytesIO()
    stream = io.TextIOWrapper(raw, encoding="cp1252")
    monkeypatch.setattr(sys, "stdout", stream)
    monkeypatch.setattr(sys, "stderr", io.TextIOWrapper(io.BytesIO(), encoding="cp1252"))
    cli._console_safe_output()
    print("\U0001f511 NEW AGENT IDENTITY GENERATED")
    stream.flush()
    assert raw.getvalue() == b"? NEW AGENT IDENTITY GENERATED\n"


def test_a_utf8_console_keeps_strict_errors(monkeypatch):
    stream = io.TextIOWrapper(io.BytesIO(), encoding="utf-8")
    monkeypatch.setattr(sys, "stdout", stream)
    monkeypatch.setattr(sys, "stderr", io.TextIOWrapper(io.BytesIO(), encoding="utf-8"))
    cli._console_safe_output()
    assert stream.errors == "strict"


def test_vouch_init_runs_on_a_legacy_code_page(tmp_path):
    """`vouch init` in its own process, with stdout in cp1252 as on a Windows
    console: it runs to the end and writes an identity."""
    import os
    import subprocess

    env = dict(os.environ)
    env.update(
        {
            "PYTHONIOENCODING": "cp1252",
            "HOME": str(tmp_path),
            "USERPROFILE": str(tmp_path),
            "VOUCH_DIR": str(tmp_path / "vouch"),
        }
    )
    env.pop("VOUCH_KEY", None)
    result = subprocess.run(
        [
            sys.executable,
            "-c",
            "import sys; from vouch.cli import main; sys.exit(main(['init', '--yes']))",
        ],
        env=env,
        capture_output=True,
    )
    assert result.returncode == 0, result.stderr.decode("cp1252", "replace")
    assert b"NEW AGENT IDENTITY" in result.stdout
