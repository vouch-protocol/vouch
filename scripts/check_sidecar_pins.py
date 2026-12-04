#!/usr/bin/env python3
"""Check the packages pin the hashes of the sidecar release they download.

``vouch sidecar`` (Python) and ``vouch-sidecar-ts`` (TypeScript) download the
sidecar binary for the version named in their launcher (``SIDECAR_VERSION``)
and refuse to install it unless the package carries that release's hashes.
The publish workflows run this check first, so a package is never published
with a pin file that lacks its own sidecar version:

    python3 scripts/check_sidecar_pins.py

It passes when both launchers name the same version, both pin files are
identical, and they pin a SHA-256 for every platform's binary of that version.
It uses the standard library only, so it runs before anything is built.

Options:
  --root PATH   the repository to check (default: this one).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from typing import Dict, List, Optional

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

PY_LAUNCHER = os.path.join("vouch", "servers", "sidecar", "launcher.py")
TS_LAUNCHER = os.path.join("packages", "sdk-ts", "src", "sidecar", "launcher.ts")
PIN_FILES = (
    os.path.join("vouch", "servers", "sidecar", "sidecar-hashes.json"),
    os.path.join("packages", "sdk-ts", "src", "sidecar", "sidecar-hashes.json"),
)
ASSETS = (
    "vouch-sidecar-linux-amd64",
    "vouch-sidecar-linux-arm64",
    "vouch-sidecar-darwin-amd64",
    "vouch-sidecar-darwin-arm64",
    "vouch-sidecar-windows-amd64.exe",
)
_DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")


def _version(root: str, path: str, pattern: str) -> str:
    with open(os.path.join(root, path), "r", encoding="utf-8") as f:
        match = re.search(pattern, f.read(), re.MULTILINE)
    if not match:
        raise ValueError(f"{path} names no sidecar version")
    return match.group(1)


def problems(root: str = ROOT) -> List[str]:
    """Everything that stops the packages from shipping; empty when they may."""
    found: List[str] = []
    try:
        py = _version(root, PY_LAUNCHER, r'^SIDECAR_VERSION = "([0-9]+\.[0-9]+\.[0-9]+)"$')
        ts = _version(
            root, TS_LAUNCHER, r"^export const SIDECAR_VERSION = '([0-9]+\.[0-9]+\.[0-9]+)';$"
        )
    except (OSError, ValueError) as e:
        return [str(e)]
    if py != ts:
        found.append(f"the launchers name different sidecar versions ({py} and {ts})")
    pins: List[Dict[str, object]] = []
    for path in PIN_FILES:
        try:
            with open(os.path.join(root, path), "r", encoding="utf-8") as f:
                data = json.load(f)
        except (OSError, ValueError) as e:
            found.append(f"{path} could not be read: {e}")
            continue
        if not isinstance(data, dict):
            found.append(f"{path} is not a JSON object")
            continue
        pins.append(data)
        entry = data.get(py)
        if not isinstance(entry, dict):
            found.append(f"{path} pins no hashes for sidecar-v{py}")
            continue
        for asset in ASSETS:
            digest = entry.get(asset)
            if not isinstance(digest, str) or not _DIGEST_RE.match(digest):
                found.append(f"{path} has no SHA-256 for {asset} of sidecar-v{py}")
    if len(pins) == len(PIN_FILES) and pins[0] != pins[1]:
        found.append("the Python and TypeScript pin files differ")
    return found


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--root", default=ROOT, help="the repository to check")
    args = parser.parse_args(argv)
    found = problems(args.root)
    for line in found:
        print(f"check_sidecar_pins: {line}", file=sys.stderr)
    if found:
        print(
            "check_sidecar_pins: run scripts/pin_sidecar_hashes.py <version> after the "
            "sidecar release is published, then publish the packages",
            file=sys.stderr,
        )
        return 1
    print("check_sidecar_pins: the packages pin every sidecar binary they download")
    return 0


if __name__ == "__main__":
    sys.exit(main())
