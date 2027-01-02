"""A plain ``go build`` of the Go sidecar before the Rust core is built stops
with the step to run, not a bare "vouch_core.h: No such file or directory"."""

from __future__ import annotations

import os
import shutil
import subprocess
from pathlib import Path

import pytest

GO_SIDECAR = Path(__file__).resolve().parent.parent / "go-sidecar"
HINT = "run bash build-native.sh in go-sidecar"


def _files_with_the_header() -> list:
    return sorted(
        p
        for p in (GO_SIDECAR / "internal" / "core").glob("*.go")
        if '#include "vouch_core.h"' in p.read_text("utf-8")
    )


def test_every_file_that_includes_the_header_names_the_step():
    files = _files_with_the_header()
    assert files, "internal/core includes vouch_core.h somewhere"
    for path in files:
        text = path.read_text("utf-8")
        guard = text.index('__has_include("vouch_core.h")')
        assert guard < text.index('#include "vouch_core.h"'), path.name
        assert HINT in text, path.name


@pytest.mark.skipif(
    shutil.which("go") is None or (shutil.which("cc") or shutil.which("gcc")) is None,
    reason="needs Go and a C compiler",
)
def test_go_build_with_no_core_says_to_run_build_native(tmp_path):
    # A copy of the package with an empty lib/, as in a fresh clone.
    for name in ("go.mod", "go.sum"):
        shutil.copy(GO_SIDECAR / name, tmp_path / name)
    shutil.copytree(GO_SIDECAR / "internal" / "core", tmp_path / "internal" / "core")
    (tmp_path / "lib").mkdir()
    env = {
        **os.environ,
        "CGO_ENABLED": "1",
        "GOFLAGS": "-mod=mod",
        "GOCACHE": str(tmp_path / "cache"),
        "GOTOOLCHAIN": "local",
    }
    run = subprocess.run(
        ["go", "build", "./internal/core"],
        cwd=str(tmp_path),
        env=env,
        capture_output=True,
        text=True,
        timeout=600,
    )
    assert run.returncode != 0
    assert HINT in run.stderr, run.stderr
    assert "No such file or directory" not in run.stderr, run.stderr
