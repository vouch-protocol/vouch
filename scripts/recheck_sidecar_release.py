#!/usr/bin/env python3
"""Check a published sidecar release byte for byte, after the upload.

The release job attaches each vouch-sidecar binary, a SHA256SUMS file and a
build provenance attestation. This script reads back what the release page
now serves and fails unless, for every platform's binary:

* the downloaded file's SHA-256 is the one SHA256SUMS lists,
* it is the digest the build provenance attestation names for that binary,
* and, when the packages already pin hashes for this version
  (vouch/servers/sidecar/sidecar-hashes.json and the TypeScript copy), the
  pinned hash too.

    python scripts/recheck_sidecar_release.py --version 0.5.0 \\
        --dir assets --attested attested/

``--attested`` is a folder of what ``gh attestation verify --format json``
printed for each binary (or one such file). Standard library only.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from typing import Dict, List

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ASSETS = [
    "vouch-sidecar-linux-amd64",
    "vouch-sidecar-linux-arm64",
    "vouch-sidecar-darwin-amd64",
    "vouch-sidecar-darwin-arm64",
    "vouch-sidecar-windows-amd64.exe",
]
PIN_FILES = (
    os.path.join(ROOT, "vouch", "servers", "sidecar", "sidecar-hashes.json"),
    os.path.join(ROOT, "packages", "sdk-ts", "src", "sidecar", "sidecar-hashes.json"),
)


def sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def read_sums(path: str) -> Dict[str, str]:
    out: Dict[str, str] = {}
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            digest, _, name = line.partition(" ")
            name = name.strip().lstrip("*")
            if len(digest) != 64 or not name or name in out:
                raise ValueError(f"SHA256SUMS line not understood: {line!r}")
            out[name] = digest.lower()
    return out


def attested_digests(path: str) -> Dict[str, List[str]]:
    """{subject name: [sha256 ...]} from gh attestation verify JSON output: a
    file holding a list of results, or a folder of such files."""
    files = (
        [os.path.join(path, n) for n in sorted(os.listdir(path)) if n.endswith(".json")]
        if os.path.isdir(path)
        else [path]
    )
    results: List[dict] = []
    for name in files:
        with open(name, "r", encoding="utf-8") as f:
            loaded = json.load(f)
        results.extend(loaded if isinstance(loaded, list) else [loaded])
    out: Dict[str, List[str]] = {}
    for result in results:
        statement = (result.get("verificationResult") or {}).get("statement") or {}
        for subject in statement.get("subject", []):
            digest = (subject.get("digest") or {}).get("sha256")
            if digest:
                out.setdefault(os.path.basename(subject.get("name", "")), []).append(digest.lower())
    return out


def pinned(version: str) -> List[Dict[str, str]]:
    pins = []
    for path in PIN_FILES:
        if not os.path.exists(path):
            continue
        with open(path, "r", encoding="utf-8") as f:
            table = json.load(f)
        entry = table.get(version)
        if isinstance(entry, dict) and entry:
            pins.append({k: str(v).lower() for k, v in entry.items()})
    return pins


def check(version: str, folder: str, attested_path: str) -> List[str]:
    problems: List[str] = []
    sums = read_sums(os.path.join(folder, "SHA256SUMS"))
    attested = attested_digests(attested_path)
    pins = pinned(version)
    for asset in ASSETS:
        path = os.path.join(folder, asset)
        if asset not in sums:
            problems.append(f"{asset}: not listed in SHA256SUMS")
            continue
        if not os.path.isfile(path):
            problems.append(f"{asset}: not on the release")
            continue
        actual = sha256(path)
        if actual != sums[asset]:
            problems.append(f"{asset}: downloaded {actual}, SHA256SUMS says {sums[asset]}")
        if actual not in attested.get(asset, []):
            problems.append(
                f"{asset}: downloaded {actual}, attested {attested.get(asset) or 'nothing'}"
            )
        for pin in pins:
            if asset in pin and pin[asset] != actual:
                problems.append(f"{asset}: downloaded {actual}, the packages pin {pin[asset]}")
        print(f"{asset}  {actual}")
    extra = sorted(set(sums) - set(ASSETS))
    if extra:
        problems.append(f"SHA256SUMS lists files the release should not carry: {extra}")
    return problems


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--version", required=True, help="the sidecar version, without the v")
    ap.add_argument("--dir", required=True, help="the folder the release assets were downloaded to")
    ap.add_argument(
        "--attested", required=True, help="gh attestation verify JSON output: a folder or a file"
    )
    args = ap.parse_args(argv)
    problems = check(args.version, args.dir, args.attested)
    for p in problems:
        print(f"MISMATCH {p}")
    if problems:
        return 1
    print(f"sidecar-v{args.version}: every binary matches SHA256SUMS and its attestation")
    return 0


if __name__ == "__main__":
    sys.exit(main())
