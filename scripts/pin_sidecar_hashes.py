#!/usr/bin/env python3
"""Pin the SHA-256 hashes of a published sidecar release into the packages.

``vouch sidecar`` (Python) and ``vouch-sidecar-ts`` (TypeScript) download the
Go sidecar binary from the ``sidecar-v<version>`` GitHub release. Each package
carries its own copy of that release's hashes, so a binary swapped on the
release page after the package shipped is refused. This script fills those
copies from the release's ``SHA256SUMS``:

    python scripts/pin_sidecar_hashes.py 0.5.0

Run it after the ``sidecar-v<version>`` tag has published its binaries and
before the Python and TypeScript releases. It refuses a ``SHA256SUMS`` that
does not list every platform's binary, and it never changes a hash already
pinned for that version unless ``--replace`` is given.

Options:
  --releases URL   where the releases are (default: the GitHub releases of
                   vouch-protocol/vouch; https only, plain http only on this
                   machine).
  --sums FILE      read SHA256SUMS from a local file instead of downloading it.
  --file PATH      a pin file to update (repeatable; default: the Python and
                   TypeScript copies in this repository).
  --replace        overwrite hashes already pinned for this version.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Dict, List, Optional

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from vouch.servers.sidecar import launcher  # noqa: E402

PIN_FILES = (
    os.path.join(ROOT, "vouch", "servers", "sidecar", "sidecar-hashes.json"),
    os.path.join(ROOT, "packages", "sdk-ts", "src", "sidecar", "sidecar-hashes.json"),
)


def release_assets() -> List[str]:
    """Every binary the release must carry, one per platform."""
    return [launcher.asset_name(f"{os_name}-{cpu}") for os_name, cpu in launcher.PLATFORMS]


def read_sums(version: str, releases: Optional[str], sums_file: Optional[str]) -> Dict[str, str]:
    """The release's SHA256SUMS as {asset: sha256}, from a file or the release."""
    if sums_file:
        with open(sums_file, "r", encoding="utf-8") as f:
            return launcher.parse_checksums(f.read())
    env = {launcher.RELEASES_ENV: releases} if releases else {}
    base = launcher._releases_url(env)
    raw = bytearray()
    launcher._fetch(
        f"{base}/sidecar-v{version}/{launcher.CHECKSUMS_NAME}",
        launcher._MAX_CHECKSUMS_BYTES,
        raw.extend,
    )
    return launcher.parse_checksums(bytes(raw).decode("utf-8"))


def pin(version: str, sums: Dict[str, str], path: str, replace: bool) -> None:
    """Write the hashes for version into the pin file at path."""
    pins = launcher.load_pinned_hashes(path)
    wanted = {name: sums[name] for name in release_assets()}
    current = pins.get(version)
    if current is not None and current != wanted and not replace:
        raise SystemExit(
            f"{path} already pins different hashes for {version}; "
            "pass --replace if the release was rebuilt on purpose"
        )
    pins[version] = wanted
    ordered = {
        v: dict(sorted(pins[v].items()))
        for v in sorted(pins, key=lambda v: tuple(int(p) for p in v.split(".")))
    }
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(ordered, f, indent=2)
        f.write("\n")


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("version", help="the sidecar version, for example 0.5.0")
    parser.add_argument("--releases", help="where the releases are")
    parser.add_argument("--sums", help="a local SHA256SUMS file")
    parser.add_argument("--file", action="append", help="a pin file to update")
    parser.add_argument("--replace", action="store_true", help="overwrite existing pins")
    args = parser.parse_args(argv)

    version = args.version[1:] if args.version.startswith("v") else args.version
    if not launcher._VERSION_RE.match(version):
        parser.error(f"{args.version!r} is not a version like 1.2.3")
    try:
        sums = read_sums(version, args.releases, args.sums)
    except (launcher.DownloadRefused, OSError, UnicodeDecodeError) as e:
        print(f"pin_sidecar_hashes: {e}", file=sys.stderr)
        return 1
    missing = [name for name in release_assets() if name not in sums]
    if missing:
        print(
            f"pin_sidecar_hashes: SHA256SUMS of sidecar-v{version} has no entry for "
            + ", ".join(missing),
            file=sys.stderr,
        )
        return 1
    for path in args.file or PIN_FILES:
        pin(version, sums, path, args.replace)
        print(f"pinned sidecar-v{version} in {path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
