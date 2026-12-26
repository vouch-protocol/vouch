"""Regenerate the whole developer reference, or check it is current.

    python3 scripts/reference/build_all.py            # write every data file
    python3 scripts/reference/build_all.py --check    # fail when one is stale
    python3 scripts/reference/build_all.py --api      # also build the Python
                                                      # and TypeScript API pages

The data files (website/src/app/reference/_data/*.json,
go-sidecar/openapi.json and the help tables gen_help.py writes) are committed. The API pages are build output, made
before each website deploy.
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
GENERATORS = [
    "gen_policy.py",
    "gen_cli.py",
    "gen_cli_flags_md.py",
    "gen_sidecar.py",
    "gen_help.py",
    "gen_refusals.py",
    "gen_sdks.py",
]


def main() -> int:
    args = sys.argv[1:]
    flags = ["--check"] if "--check" in args else []
    status = 0
    for script in GENERATORS:
        result = subprocess.run([sys.executable, str(HERE / script), *flags])
        status |= result.returncode
    if "--api" in args and not flags:
        status |= subprocess.run([sys.executable, str(HERE / "gen_api_docs.py")]).returncode
    return status


if __name__ == "__main__":
    raise SystemExit(main())
