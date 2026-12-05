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


def test_vouch_init_runs_on_a_legacy_code_page(tmp_path, monkeypatch):
    raw = io.BytesIO()
    monkeypatch.setattr(sys, "stdout", io.TextIOWrapper(raw, encoding="cp1252"))
    monkeypatch.setattr(sys, "stderr", io.TextIOWrapper(io.BytesIO(), encoding="cp1252"))
    monkeypatch.setenv("VOUCH_DIR", str(tmp_path / "vouch"))
    monkeypatch.setenv("HOME", str(tmp_path))
    code = cli.main(["init", "--yes"])
    sys.stdout.flush()
    assert code in (0, None)
    assert raw.getvalue()
