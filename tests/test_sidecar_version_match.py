"""The Go sidecar and both launchers name the same sidecar version."""

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _find(path: str, pattern: str) -> str:
    text = (ROOT / path).read_text(encoding="utf-8")
    match = re.search(pattern, text, re.MULTILINE)
    assert match, f"no version found in {path}"
    return match.group(1)


def test_sidecar_version_matches_everywhere() -> None:
    go = _find("go-sidecar/cmd/vouch-sidecar/main.go", r'^const Version = "([0-9.]+)"')
    py = _find("vouch/servers/sidecar/launcher.py", r'^SIDECAR_VERSION = "([0-9.]+)"')
    ts = _find(
        "packages/sdk-ts/src/sidecar/launcher.ts",
        r"^export const SIDECAR_VERSION = '([0-9.]+)';",
    )
    assert go == py == ts
