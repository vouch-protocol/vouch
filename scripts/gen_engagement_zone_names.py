#!/usr/bin/env python3
"""
Generate the engagement grant's accepted time zone names from one IANA
time zone database release.

    python -I scripts/gen_engagement_zone_names.py --tzdata DIR

DIR is an unpacked IANA release (tzdataYYYYx.tar.gz from
https://data.iana.org/time-zones/releases/). It must hold `version`,
`zone1970.tab`, `zone.tab`, `backward` and `etcetera`, the two data files
that hold `Link` lines (`etcetera` links `GMT` to `Etc/GMT`). The release must be the one the
pinned `jiff-tzdb` crate bundles, read from that crate's own `tzname.rs`
(found in the cargo registry, or given with --jiff-tzdb).

The accepted names are `UTC` and every name in `zone1970.tab` or `zone.tab`
(docs/engagement/adr/001-engagement-grant.md, 3.3.13). Every other name the
bundled database knows is sorted into: renamed to `UTC` (`Etc/UTC`,
`Etc/GMT`), a fixed offset (`Etc/GMT+N`, `Etc/GMT-N`, N not zero), or a
legacy name, with the zone the release links it to.

Writes:
  core/vouch-core/src/engagement/time/zone_names.rs
  test-vectors/engagement-grant/time/versions.json
  test-vectors/engagement-grant/time/zone-name-lists.json

The accepted list only grows: when a generated file already exists, every
name it accepts must still be accepted, or the generator stops.

When the system copy in /usr/share/zoneinfo holds the same release (its
`tzdata.zi` says so), the generator also checks that its `zone1970.tab` and
`zone.tab` are byte-identical to the release's, and that every link in its
`tzdata.zi` is one the release's link files hold. Every check runs before
anything is written. Standard library only.
"""

from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
import re
import sys
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

ROOT = Path(__file__).resolve().parents[1]
RUST_OUT = ROOT / "core" / "vouch-core" / "src" / "engagement" / "time" / "zone_names.rs"
VERSIONS_OUT = ROOT / "test-vectors" / "engagement-grant" / "time" / "versions.json"
LISTS_OUT = ROOT / "test-vectors" / "engagement-grant" / "time" / "zone-name-lists.json"
JIFF_TZDB_VERSION = "1.0.0"
RENAMED_TO_UTC = ("Etc/GMT", "Etc/UTC")
FIXED_RE = re.compile(r"^Etc/GMT[+-]([0-9]+)$")


def fail(msg: str) -> None:
    sys.stderr.write(f"gen_engagement_zone_names: {msg}\n")
    sys.exit(1)


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def tab_names(path: Path) -> List[str]:
    out = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line or line.startswith("#"):
            continue
        fields = line.split("\t")
        if len(fields) < 3:
            fail(f"{path.name}: malformed line {line!r}")
        out.append(fields[2])
    return out


LINK_FILES = ("backward", "etcetera")
OTHER_DATA_FILES = (
    "africa",
    "antarctica",
    "asia",
    "australasia",
    "europe",
    "northamerica",
    "southamerica",
    "factory",
)


def read_links(tzdata: Path) -> Dict[str, str]:
    """The `Link` lines of `backward` and `etcetera`. Since 2024b `backward`
    also defines a few legacy zones of its own (`EST5EDT` and friends) with
    `Rule` and `Zone` lines; those names are no links and stay legacy names.
    No other data file of the release may hold a link."""
    links: Dict[str, str] = {}
    for fname in LINK_FILES:
        for line in (tzdata / fname).read_text(encoding="utf-8").splitlines():
            body = line.split("#", 1)[0].split()
            if not body or body[0] != "Link":
                continue
            if len(body) != 3:
                fail(f"{fname}: unexpected line {line!r}")
            target, name = body[1], body[2]
            if name in links:
                fail(f"{fname}: {name} linked twice")
            links[name] = target
    for fname in OTHER_DATA_FILES:
        path = tzdata / fname
        if path.exists() and any(
            l.startswith("Link") for l in path.read_text(encoding="utf-8").splitlines()
        ):
            fail(f"{fname} holds a Link line; add it to LINK_FILES")
    return links


def resolve(links: Dict[str, str], name: str) -> str:
    seen = set()
    while name in links:
        if name in seen:
            fail(f"link loop at {name}")
        seen.add(name)
        name = links[name]
    return name


def find_jiff_tzdb(explicit: Optional[str]) -> Path:
    if explicit:
        return Path(explicit)
    home = Path(os.path.expanduser("~"))
    hits = sorted(
        glob.glob(
            str(home / ".cargo" / "registry" / "src" / "*" / f"jiff-tzdb-{JIFF_TZDB_VERSION}")
        )
    )
    if not hits:
        fail(
            f"jiff-tzdb {JIFF_TZDB_VERSION} not found in the cargo registry; run cargo fetch or pass --jiff-tzdb"
        )
    return Path(hits[0])


def jiff_tzdb_index(crate: Path) -> Tuple[str, List[Tuple[str, int, int]]]:
    text = (crate / "tzname.rs").read_text(encoding="utf-8")
    m = re.search(r'VERSION: &str = "([0-9]{4}[a-z])";', text)
    if not m:
        fail("tzname.rs: no VERSION")
    entries = [
        (n, int(a), int(b)) for n, a, b in re.findall(r'\(r"([^"]+)", (\d+)\.\.(\d+)\)', text)
    ]
    if not entries:
        fail("tzname.rs: no names")
    return m.group(1), entries


def system_check(release: str, tzdata: Path, links: Dict[str, str]) -> str:
    sysdir = Path("/usr/share/zoneinfo")
    zi = sysdir / "tzdata.zi"
    if not zi.exists():
        return "system copy: no tzdata.zi, not checked"
    first = zi.read_text(encoding="utf-8").splitlines()[0]
    if first.strip() != f"# version {release}":
        return f"system copy: {first.strip()!r}, not release {release}, not checked"
    for tab in ("zone1970.tab", "zone.tab"):
        if (sysdir / tab).read_bytes() != (tzdata / tab).read_bytes():
            fail(f"system copy of {tab} differs from the release's")
    n = 0
    for line in zi.read_text(encoding="utf-8").splitlines():
        if line.startswith("L "):
            _, target, name = line.split()
            if name not in links:
                fail(f"system tzdata.zi has link {name} that the release's link files lack")
            if resolve(links, name) != resolve(links, target):
                fail(f"system tzdata.zi links {name} to {target}, the release does not")
            n += 1
    return f"system copy: release {release}, tab files identical, its {n} links all in the release's link files"


def rust_str_list(names: List[str]) -> str:
    return "\n".join(f'    "{n}",' for n in names)


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--tzdata", required=True, help="unpacked IANA release directory")
    ap.add_argument("--jiff-tzdb", help="jiff-tzdb crate source directory")
    args = ap.parse_args()

    tzdata = Path(args.tzdata)
    release = (tzdata / "version").read_text(encoding="utf-8").strip()
    if not re.fullmatch(r"[0-9]{4}[a-z]", release):
        fail(f"release version {release!r} is not a release name")
    crate = find_jiff_tzdb(args.jiff_tzdb)
    bundled, index = jiff_tzdb_index(crate)
    if bundled != release:
        fail(f"jiff-tzdb {JIFF_TZDB_VERSION} bundles {bundled}, the release given is {release}")

    z1970 = tab_names(tzdata / "zone1970.tab")
    ztab = tab_names(tzdata / "zone.tab")
    links = read_links(tzdata)
    jiff_names = {n for n, _, _ in index}

    accepted: Set[str] = {"UTC"} | set(z1970) | set(ztab)
    lower: Dict[str, str] = {}
    for n in accepted:
        if not n.isascii():
            fail(f"{n!r} is not ASCII")
        if n.lower() in lower:
            fail(f"{n} and {lower[n.lower()]} differ only by case")
        lower[n.lower()] = n
    missing = sorted(n for n in accepted if n not in jiff_names)
    if missing:
        fail(f"names in the tab files but not in jiff-tzdb: {missing}")

    if RUST_OUT.exists():
        text = RUST_OUT.read_text(encoding="utf-8")
        block = text.split("static ACCEPTED", 1)[1].split("];", 1)[0]
        old = set(re.findall(r'^    "([^"]+)",$', block, re.M))
        if "UTC" not in old:
            fail(f"could not read the accepted list from {RUST_OUT.name}")
        dropped = sorted(old - accepted)
        if dropped:
            fail(f"the accepted list only grows; these would be dropped: {dropped}")

    fixed: List[str] = []
    legacy: List[Tuple[str, str]] = []
    for n in sorted(jiff_names, key=lambda s: s.encode()):
        if n in accepted or n in RENAMED_TO_UTC:
            continue
        m = FIXED_RE.match(n)
        if m and int(m.group(1)) != 0:
            fixed.append(n)
            continue
        target = resolve(links, n) if n in links else ""
        legacy.append((n, target))
    for n in RENAMED_TO_UTC:
        if n not in jiff_names:
            fail(f"{n} is not in jiff-tzdb")
    every = accepted | set(RENAMED_TO_UTC) | set(fixed) | {n for n, _ in legacy}
    if every != jiff_names | {"UTC"}:
        fail("the sorted sets do not cover jiff-tzdb's names exactly")
    lowers = [n.lower() for n in every]
    if len(set(lowers)) != len(lowers):
        fail("two known names differ only by case")

    acc_sorted = sorted(accepted, key=lambda s: s.encode())
    dat = crate / "concatenated-zoneinfo.dat"
    files = {
        "zone1970.tab": sha256(tzdata / "zone1970.tab"),
        "zone.tab": sha256(tzdata / "zone.tab"),
        "backward": sha256(tzdata / "backward"),
        "etcetera": sha256(tzdata / "etcetera"),
    }
    system_note = system_check(release, tzdata, links)
    accepted_sha = hashlib.sha256("\n".join(acc_sorted).encode()).hexdigest()

    legacy_rows = "\n".join(f'    ("{n}", "{t}"),' for n, t in legacy)
    rust = f"""// @generated by scripts/gen_engagement_zone_names.py from IANA time zone
// database release {release} (zone1970.tab, zone.tab, backward and etcetera).
// Do not edit.
//
// The engagement grant's accepted zone names are `UTC` and every name in the
// release's zone1970.tab or zone.tab (ADR 001, 3.3.13). Every other name the
// bundled database knows is renamed to `UTC`, a fixed offset, or a legacy name.

/// The IANA release these tables come from.
pub(super) const ZONE_RELEASE: &str = "{release}";
/// SHA-256 of the release's zone1970.tab.
pub(super) const ZONE1970_TAB_SHA256: &str = "{files["zone1970.tab"]}";
/// SHA-256 of the release's zone.tab.
pub(super) const ZONE_TAB_SHA256: &str = "{files["zone.tab"]}";
/// SHA-256 of the release's backward file.
pub(super) const BACKWARD_SHA256: &str = "{files["backward"]}";
/// SHA-256 of the release's etcetera file.
pub(super) const ETCETERA_SHA256: &str = "{files["etcetera"]}";
/// SHA-256 of the accepted names, sorted by bytes and joined with newlines.
pub(super) const ACCEPTED_SHA256: &str = "{accepted_sha}";

/// Accepted names, sorted by bytes.
pub(super) static ACCEPTED: &[&str] = &[
{rust_str_list(acc_sorted)}
];

/// Names the builder writes as `UTC` (`zone_renamed`).
pub(super) static RENAMED_TO_UTC: &[&str] = &[
{rust_str_list(list(RENAMED_TO_UTC))}
];

/// `Etc/GMT+N` and `Etc/GMT-N` with N not zero (`time_zone_fixed_offset`).
pub(super) static FIXED_OFFSET: &[&str] = &[
{rust_str_list(fixed)}
];

/// Every other name the database knows (`time_zone_legacy_name`), sorted by
/// bytes, with the zone the release links it to ("" when it is no link).
pub(super) static LEGACY: &[(&str, &str)] = &[
{legacy_rows}
];
"""
    RUST_OUT.parent.mkdir(parents=True, exist_ok=True)
    RUST_OUT.write_text(rust, encoding="utf-8")

    versions = {
        "description": "The IANA time zone database release behind the engagement grant's time rules, and the files its accepted zone names come from. Written by scripts/gen_engagement_zone_names.py.",
        "timeZone": release,
        "jiffTzdb": JIFF_TZDB_VERSION,
        "concatenatedZoneinfoSha256": sha256(dat),
        "sourceSha256": files,
        "acceptedNames": len(acc_sorted),
        "acceptedNamesSha256": accepted_sha,
        "fixedOffsetNames": len(fixed),
        "legacyNames": len(legacy),
    }
    VERSIONS_OUT.parent.mkdir(parents=True, exist_ok=True)
    VERSIONS_OUT.write_text(
        json.dumps(versions, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    lists = {
        "description": "Every name the bundled time zone database knows, sorted by how the engagement grant reads it (design 3.3.13). Written by scripts/gen_engagement_zone_names.py.",
        "timeZone": release,
        "accepted": acc_sorted,
        "renamedToUtc": list(RENAMED_TO_UTC),
        "fixedOffset": fixed,
        "legacy": [{"name": n, "linksTo": t} for n, t in legacy],
    }
    LISTS_OUT.write_text(json.dumps(lists, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")

    print(
        f"release {release}: {len(acc_sorted)} accepted, {len(fixed)} fixed offset, {len(legacy)} legacy"
    )
    print(system_note)
    for path in (RUST_OUT, VERSIONS_OUT, LISTS_OUT):
        print(f"wrote {path.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
