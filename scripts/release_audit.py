#!/usr/bin/env python3
"""
Check that a release really shipped, and say so in one report.

A release is done only when all of these hold:

* every workflow run on main since the release merge finished green (a run
  that was skipped on purpose counts as green, a failed or cancelled one
  does not);
* the publish run of each release tag succeeded;
* every registry serves the version the repository names: PyPI, npm and
  crates.io, and the sidecar binaries on GitHub with the hashes the Python
  and npm packages pin;
* every page in the live site's sitemap answers, and so do the API
  reference pages;
* the fresh-install journey ran after the publish and passed.

The versions are read from the repository's own manifests at ``--ref``. Each
check prints PASS or FAIL with a link to its evidence, and the script exits 1
when anything failed, so a release is never called done on a partial result.

    python scripts/release_audit.py --since <merge-sha>
    python scripts/release_audit.py --since <merge-sha> --report audit.md

Needs the GitHub CLI (``gh``) signed in, for the workflow runs.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import re
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

REPO = "vouch-protocol/vouch"
SITE = "https://vouch-protocol.org"
ROOT = Path(__file__).resolve().parents[1]
USER_AGENT = "vouch-protocol-release-audit"

# Workflow runs that end as "skipped" by design (they act only on some events).
GREEN = {"success", "skipped", "neutral"}

SIDECAR_ASSETS = (
    "vouch-sidecar-darwin-amd64",
    "vouch-sidecar-darwin-arm64",
    "vouch-sidecar-linux-amd64",
    "vouch-sidecar-linux-arm64",
    "vouch-sidecar-windows-amd64.exe",
)


class Audit:
    def __init__(self) -> None:
        self.lines: List[str] = []
        self.failed = 0

    def section(self, title: str) -> None:
        self.lines.append("")
        self.lines.append("## " + title)

    def check(self, ok: bool, what: str, evidence: str = "") -> None:
        mark = "PASS" if ok else "FAIL"
        if not ok:
            self.failed += 1
        line = "- %s  %s" % (mark, what)
        if evidence:
            line += "  (%s)" % evidence
        self.lines.append(line)
        print(line, flush=True)


def git_show(ref: str, path: str) -> str:
    return subprocess.check_output(
        ["git", "-C", str(ROOT), "show", "%s:%s" % (ref, path)], text=True
    )


def versions(ref: str) -> Dict[str, str]:
    def toml_version(path: str) -> str:
        found = re.search(r'^version\s*=\s*"([^"]+)"', git_show(ref, path), re.M)
        if not found:
            raise SystemExit("no version in %s at %s" % (path, ref))
        return found.group(1)

    def pkg_version(path: str) -> str:
        return str(json.loads(git_show(ref, path))["version"])

    launcher = git_show(ref, "vouch/servers/sidecar/launcher.py")
    sidecar = re.search(r'^SIDECAR_VERSION\s*=\s*"([^"]+)"', launcher, re.M)
    if not sidecar:
        raise SystemExit("no SIDECAR_VERSION at %s" % ref)
    csproj = git_show(ref, "sdks/dotnet/VouchCore/VouchCore.csproj")
    dotnet = re.search(r"<Version>([^<]+)</Version>", csproj)
    server = json.loads(git_show(ref, "packages/vouch-mcp-signer/server.json"))
    package_swift = git_show(ref, "sdks/swift/Package.swift")
    swift = re.search(r"releases/download/(swift-v[^/]+)/", package_swift)
    return {
        "nuget:VouchProtocol.Core": dotnet.group(1) if dotnet else "missing",
        "mcp-registry:" + str(server.get("name")): str(server.get("version")),
        "swift-binary": swift.group(1) if swift else "missing",
        "pypi:vouch-protocol": toml_version("pyproject.toml"),
        "pypi:vouch-mcp-signer": toml_version("packages/vouch-mcp-signer/pyproject.toml"),
        "pypi:vouch-mcp": toml_version("packages/vouch-mcp/pyproject.toml"),
        "npm:@vouch-protocol-official/core-wasm": toml_version("core/wasm/Cargo.toml"),
        "npm:@vouch-protocol-official/sdk": pkg_version("packages/sdk-ts/package.json"),
        "npm:@vouch-protocol-official/mcp-guard": pkg_version("packages/vouch-mcp-ts/package.json"),
        "crates:vouch-core": toml_version("core/vouch-core/Cargo.toml"),
        "sidecar": sidecar.group(1),
    }


def fetch(url: str, timeout: float = 30.0) -> Tuple[int, bytes]:
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as response:
            return response.status, response.read()
    except urllib.error.HTTPError as exc:
        return exc.code, b""
    except (urllib.error.URLError, OSError) as exc:
        return 0, str(exc).encode()


def utc(stamp: str) -> datetime.datetime:
    """A timestamp from git or GitHub, as an aware UTC time (they use
    different zones, so their text cannot be compared)."""
    return datetime.datetime.fromisoformat(stamp.replace("Z", "+00:00")).astimezone(
        datetime.timezone.utc
    )


def merged_at(since: str) -> datetime.datetime:
    text = subprocess.check_output(
        ["git", "-C", str(ROOT), "show", "-s", "--format=%cI", since], text=True
    ).strip()
    return utc(text)


def gh_json(args: List[str]) -> Any:
    out = subprocess.check_output(["gh"] + args, text=True)
    return json.loads(out)


def check_main_runs(audit: Audit, since: str) -> None:
    audit.section("Workflow runs on main since %s" % since[:12])
    created = merged_at(since)
    runs = gh_json(
        [
            "run",
            "list",
            "-R",
            REPO,
            "--branch",
            "main",
            "--limit",
            "200",
            "--json",
            "databaseId,name,status,conclusion,createdAt,url",
        ]
    )
    latest: Dict[str, Dict[str, Any]] = {}
    for run in runs:
        if utc(run["createdAt"]) < created:
            continue
        name = run["name"]
        if name not in latest or utc(run["createdAt"]) > utc(latest[name]["createdAt"]):
            latest[name] = run
    if not latest:
        audit.check(False, "no workflow ran on main since the merge")
        return
    for name in sorted(latest):
        run = latest[name]
        if run["status"] != "completed":
            audit.check(False, "%s is still %s" % (name, run["status"]), run["url"])
            continue
        audit.check(run["conclusion"] in GREEN, "%s: %s" % (name, run["conclusion"]), run["url"])


def check_tag_runs(audit: Audit, found: Dict[str, str]) -> None:
    audit.section("Publish runs for the release tags")
    tags = {
        "rust-v" + found["crates:vouch-core"]: "Publish crates.io",
        "npm-v" + found["npm:@vouch-protocol-official/sdk"]: "Publish npm",
        "py-v" + found["pypi:vouch-protocol"]: "Publish PyPI",
        "sidecar-v" + found["sidecar"]: "Sidecar binaries",
    }
    for tag, workflow in tags.items():
        runs = gh_json(
            [
                "run",
                "list",
                "-R",
                REPO,
                "--branch",
                tag,
                "--limit",
                "20",
                "--json",
                "name,status,conclusion,url,createdAt",
            ]
        )
        mine = sorted(
            (r for r in runs if r["name"].lower() == workflow.lower()),
            key=lambda r: utc(r["createdAt"]),
        )
        if not mine:
            audit.check(False, "%s: no %s run" % (tag, workflow))
            continue
        last = mine[-1]
        audit.check(
            last["status"] == "completed" and last["conclusion"] == "success",
            "%s: %s %s" % (tag, workflow, last["conclusion"] or last["status"]),
            last["url"],
        )


def check_registries(audit: Audit, found: Dict[str, str]) -> None:
    audit.section("Registries")
    for key, version in sorted(found.items()):
        kind, _, name = key.partition(":")
        if kind == "pypi":
            url = "https://pypi.org/pypi/%s/%s/json" % (name, version)
        elif kind == "npm":
            url = "https://registry.npmjs.org/%s/%s" % (name.replace("/", "%2F"), version)
        elif kind == "crates":
            url = "https://crates.io/api/v1/crates/%s/%s" % (name, version)
        else:
            continue
        status, _ = fetch(url)
        audit.check(status == 200, "%s %s on %s" % (name, version, kind), url)


def ghcr_tags(image: str) -> List[str]:
    status, body = fetch("https://ghcr.io/token?scope=repository:%s:pull" % image)
    if status != 200:
        return []
    token = json.loads(body.decode())["token"]
    request = urllib.request.Request(
        "https://ghcr.io/v2/%s/tags/list?n=1000" % image,
        headers={"User-Agent": USER_AGENT, "Authorization": "Bearer " + token},
    )
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            return list(json.loads(response.read().decode()).get("tags") or [])
    except (urllib.error.URLError, OSError):
        return []


def check_other_channels(audit: Audit, found: Dict[str, str]) -> None:
    audit.section("Other channels")
    version = found["nuget:VouchProtocol.Core"]
    status, body = fetch("https://api.nuget.org/v3-flatcontainer/vouchprotocol.core/index.json")
    listed = json.loads(body.decode()).get("versions", []) if status == 200 else []
    audit.check(
        version in listed,
        "VouchProtocol.Core %s on NuGet" % version,
        "listed: %s" % ", ".join(listed[-3:]),
    )

    for key, wanted in found.items():
        if key.startswith("mcp-registry:"):
            name = key.split(":", 1)[1]
            status, body = fetch(
                "https://registry.modelcontextprotocol.io/v0/servers?search=%s&version=latest"
                % name
            )
            got = []
            if status == 200:
                got = [
                    s["server"]["version"]
                    for s in json.loads(body.decode()).get("servers", [])
                    if s["server"].get("name") == name
                ]
            audit.check(
                wanted in got, "%s %s in the MCP registry" % (name, wanted), "listed: %s" % got
            )

    sidecar_tags = ghcr_tags("vouch-protocol/sidecar")
    audit.check(
        found["sidecar"] in sidecar_tags, "ghcr.io/vouch-protocol/sidecar:%s" % found["sidecar"]
    )
    heartbeat = found["pypi:vouch-protocol"]
    heartbeat_tags = ghcr_tags("vouch-protocol/heartbeat")
    audit.check(heartbeat in heartbeat_tags, "ghcr.io/vouch-protocol/heartbeat:%s" % heartbeat)

    swift = found["swift-binary"]
    core = found["crates:vouch-core"]
    audit.check(
        swift == "swift-v" + core, "Package.swift downloads the core built for %s" % core, swift
    )
    status, _ = fetch(
        "https://github.com/%s/releases/download/%s/vouch_coreFFI.xcframework.zip" % (REPO, swift)
    )
    audit.check(status == 200, "the Swift core binary %s is on GitHub" % swift)


def check_sidecar(audit: Audit, found: Dict[str, str], ref: str) -> None:
    version = found["sidecar"]
    tag = "sidecar-v" + version
    audit.section("Sidecar %s binaries and pins" % version)
    base = "https://github.com/%s/releases/download/%s/" % (REPO, tag)
    status, sums_text = fetch(base + "SHA256SUMS")
    audit.check(status == 200, "%s has SHA256SUMS" % tag, base + "SHA256SUMS")
    sums: Dict[str, str] = {}
    for line in sums_text.decode("utf-8", "replace").splitlines():
        parts = line.split()
        if len(parts) == 2:
            sums[parts[1].lstrip("*")] = parts[0]
    pins = {
        "Python": json.loads(git_show(ref, "vouch/servers/sidecar/sidecar-hashes.json")),
        "npm": json.loads(git_show(ref, "packages/sdk-ts/src/sidecar/sidecar-hashes.json")),
    }
    for asset in SIDECAR_ASSETS:
        status, body = fetch(base + asset, timeout=120.0)
        if status != 200:
            audit.check(False, "%s is on the release" % asset, base + asset)
            continue
        digest = hashlib.sha256(body).hexdigest()
        audit.check(sums.get(asset) == digest, "%s matches SHA256SUMS" % asset)
        for where, table in pins.items():
            pinned = (table.get(version) or {}).get(asset)
            audit.check(pinned == digest, "%s pinned in the %s package" % (asset, where))


def check_site(audit: Audit) -> None:
    audit.section("Live site")
    status, body = fetch(SITE + "/sitemap.xml")
    audit.check(status == 200, "sitemap.xml answers", SITE + "/sitemap.xml")
    pages = re.findall(r"<loc>([^<]+)</loc>", body.decode("utf-8", "replace"))
    pages += [SITE + "/reference/python/", SITE + "/reference/typescript/"]
    bad = []
    for page in pages:
        code, _ = fetch(page)
        if code != 200:
            bad.append("%s -> %s" % (page, code))
    audit.check(not bad, "%d pages answer" % len(pages), "; ".join(bad[:10]))


def check_journey(audit: Audit, since: str) -> None:
    audit.section("Fresh-install journey")
    created = merged_at(since)
    runs = gh_json(
        [
            "run",
            "list",
            "-R",
            REPO,
            "--workflow",
            "fresh-install-journey.yml",
            "--limit",
            "50",
            "--json",
            "conclusion,status,createdAt,url,event",
        ]
    )
    ran = [
        r
        for r in runs
        if utc(r["createdAt"]) >= created and r["conclusion"] not in ("skipped", None)
    ]
    if not ran:
        audit.check(
            False, "the journey has not run since the merge (run it with workflow_dispatch)"
        )
        return
    last = max(ran, key=lambda r: utc(r["createdAt"]))
    audit.check(
        last["conclusion"] == "success", "latest journey: %s" % last["conclusion"], last["url"]
    )


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    ap.add_argument("--since", required=True, help="the release merge commit on main")
    ap.add_argument(
        "--ref", default="origin/main", help="where to read the versions (default origin/main)"
    )
    ap.add_argument("--report", help="also write the report to this Markdown file")
    args = ap.parse_args(argv)

    found = versions(args.ref)
    audit = Audit()
    audit.lines.append("# Release audit")
    audit.lines.append("")
    audit.lines.append("Versions read from %s:" % args.ref)
    for key, version in sorted(found.items()):
        audit.lines.append("- %s %s" % (key, version))
    print("\n".join(audit.lines), flush=True)

    check_main_runs(audit, args.since)
    check_tag_runs(audit, found)
    check_registries(audit, found)
    check_sidecar(audit, found, args.ref)
    check_other_channels(audit, found)
    check_site(audit)
    check_journey(audit, args.since)

    verdict = "SHIPPED" if audit.failed == 0 else "NOT DONE: %d check(s) failed" % audit.failed
    audit.lines.append("")
    audit.lines.append("**%s**" % verdict)
    print("\n" + verdict)
    if args.report:
        Path(args.report).write_text("\n".join(audit.lines) + "\n", encoding="utf-8")
    return 0 if audit.failed == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
