#!/usr/bin/env python3
"""
Write the engagement grant's own pinned tables
(docs/engagement/adr/001-engagement-grant.md, 3.3.1, 3.3.3, 3.3.5, 3.3.6, 3.11):

- core/vouch-core/src/engagement/names/separators.rs: every code point whose
  NFKC form holds a full stop or a label separator (U+002E, U+3002, U+FF0E,
  U+FF61), derived from Python's unicodedata. An A-label that decodes to one
  of them is refused (rule 11 of 3.3.1).
- core/vouch-core/src/engagement/addresses/tables.rs: the special-range
  classes, the forbidden and documentation ranges, the IPv6 ranges that carry
  an IPv4 address, and the cloud metadata table, all written from the design
  record's own entries below.
- core/vouch-core/src/engagement/record/ignorable.rs: Unicode's
  Default_Ignorable_Code_Point, the characters that print as nothing, which
  a text may not start or end with (3.3.16, round 13 F13-6). The ranges are
  the record's 17, pinned to the core's one recorded Unicode version (the
  separators' version, which is also Python's unicodedata version here).
- the matching entries of test-vectors/engagement-grant/versions.json: the
  Unicode version and the size of the separator set and of the ignorable
  set, the profile, and the version and SHA-256 of each table. A table's
  SHA-256 is taken over its JSON form below, serialized with sorted keys and
  no white space (the JCS form, since every value is ASCII).

    python -I scripts/gen_engagement_tables.py
    python -I scripts/gen_engagement_tables.py --ucd <DerivedCoreProperties.txt>
    python -I scripts/gen_engagement_tables.py --iana <folder>

With --ucd, the script reads one fetched copy of the Unicode Character
Database file DerivedCoreProperties.txt of the recorded version, checks its
SHA-256 against the one pinned below, derives Default_Ignorable_Code_Point
from it, and stops unless that equals the pinned ranges. Python's
unicodedata does not hold this property, so without --ucd the pinned ranges
are written as they are.

With --iana, the script also reads iana-ipv4-special-registry-1.csv and
iana-ipv6-special-registry-1.csv from a folder that holds one fetched copy of
the IANA special-purpose address registries, prints every difference between
them and the special-range table, and records the snapshot's date and SHA-256
values. It never changes a table from the registry: a change is a decision
for the profile, made in the design record first.

Standard library only. A rerun gives no diff.
"""

from __future__ import annotations

import argparse
import csv
import datetime
import hashlib
import ipaddress
import json
import sys
import unicodedata
from pathlib import Path
from typing import Dict, List, Optional, Tuple

ROOT = Path(__file__).resolve().parents[1]
SEPARATORS_RS = ROOT / "core/vouch-core/src/engagement/names/separators.rs"
TABLES_RS = ROOT / "core/vouch-core/src/engagement/addresses/tables.rs"
IGNORABLE_RS = ROOT / "core/vouch-core/src/engagement/record/ignorable.rs"
VERSIONS = ROOT / "test-vectors/engagement-grant/versions.json"

PROFILE = "vouch-engagement-grant/1"

# 3.3.5, in the record's order. Round 6 adds two IANA entries that are not
# globally reachable: 2001::/23 (IETF Protocol Assignments) to ietf_protocol,
# and 100:0:0:1::/64 (Dummy IPv6 Prefix) to discard_only. Ranges may nest
# across classes (benchmarking's 2001:2::/48 lies inside 2001::/23): an allow
# block needs every class it overlaps acknowledged.
SPECIAL_CLASSES: List[Tuple[str, List[str]]] = [
    ("private_use", ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]),
    ("shared_address", ["100.64.0.0/10"]),
    ("link_local", ["169.254.0.0/16", "fe80::/10"]),
    ("ietf_protocol", ["192.0.0.0/24", "2001::/23"]),
    ("relay_anycast", ["192.88.99.0/24"]),
    ("benchmarking", ["198.18.0.0/15", "2001:2::/48"]),
    ("unique_local", ["fc00::/7"]),
    ("site_local", ["fec0::/10"]),
    ("discard_only", ["100::/64", "100:0:0:1::/64"]),
    ("segment_routing", ["5f00::/16"]),
]

# 3.3.5: forbidden, always. Round 21 (F21-2) moves loopback here from the
# classes: like 0.0.0.0/8, it names the sender's own host.
FORBIDDEN = [
    "0.0.0.0/8",
    "127.0.0.0/8",
    "224.0.0.0/4",
    "240.0.0.0/4",
    "::/128",
    "::1/128",
    "ff00::/8",
]

# 3.3.5: documentation ranges, which need no acknowledgement.
DOCUMENTATION = ["192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32", "3fff::/20"]

# 3.3.3: IPv6 ranges that carry an IPv4 address, in the record's order.
# (name, prefix, refusal code, where the IPv4 address sits)
CARRYING: List[Tuple[str, str, str, str]] = [
    ("ipv4_mapped", "::ffff:0:0/96", "address_ipv4_mapped", "low32"),
    ("ipv4_compatible", "::/96", "address_embeds_ipv4", "low32"),  # other than :: and ::1
    ("siit", "::ffff:0:0:0/96", "address_embeds_ipv4", "low32"),
    ("nat64_well_known", "64:ff9b::/96", "address_embeds_ipv4", "rfc6052"),
    ("nat64_local_use", "64:ff9b:1::/48", "address_embeds_ipv4", "rfc6052"),
    ("6to4", "2002::/16", "address_embeds_ipv4", "6to4"),
    ("teredo", "2001::/32", "address_embeds_ipv4", "teredo"),
]

# 3.3.6: cloud metadata table, version 1. The record names these addresses;
# the names are the metadata host names the same sources publish. The sources
# are named in words: this stage did not fetch them (see the build notes).
CLOUD_METADATA_VERSION = 1
CLOUD_METADATA: List[Dict[str, object]] = [
    {
        "kind": "address",
        "value": "169.254.169.254",
        "source": "Amazon EC2 instance metadata service (IMDS), IPv4; the same address serves "
        "the metadata services of Microsoft Azure, Google Compute Engine and Oracle Cloud",
    },
    {
        "kind": "address",
        "value": "fd00:ec2::254",
        "source": "Amazon EC2 instance metadata service (IMDS), IPv6",
    },
    {
        "kind": "address",
        "value": "169.254.170.2",
        "source": "Amazon ECS task metadata and task role credential endpoint",
    },
    {
        "kind": "address",
        "value": "169.254.170.23",
        "source": "Amazon EKS Pod Identity Agent credential endpoint, IPv4",
    },
    {
        "kind": "address",
        "value": "fd00:ec2::23",
        "source": "Amazon EKS Pod Identity Agent credential endpoint, IPv6",
    },
    {
        "kind": "address",
        "value": "100.100.100.200",
        "source": "Alibaba Cloud ECS instance metadata service",
    },
    {
        "kind": "address",
        "value": "168.63.129.16",
        "source": "Microsoft Azure platform address (WireServer and the VM agent's host channel)",
    },
    {
        "kind": "name",
        "value": "metadata.google.internal",
        "addresses": ["169.254.169.254"],
        "source": "Google Compute Engine metadata server host name",
    },
]

SEPARATOR_TARGETS = ("\u002e", "\u3002", "\uff0e", "\uff61")

# 3.3.16 (round 13 F13-6): Unicode's Default_Ignorable_Code_Point, as the
# record lists it: 17 inclusive ranges. The core records one Unicode version,
# the separators'; the set is pinned to it and checked against that
# version's DerivedCoreProperties.txt with --ucd.
UNICODE_VERSION = "15.1.0"
IGNORABLE_SOURCE = "https://www.unicode.org/Public/15.1.0/ucd/DerivedCoreProperties.txt"
IGNORABLE_SOURCE_SHA256 = "f55d0db69123431a7317868725b1fcbf1eab6b265d756d1bd7f0f6d9f9ee108b"
DEFAULT_IGNORABLE: List[Tuple[int, int]] = [
    (0x00AD, 0x00AD),
    (0x034F, 0x034F),
    (0x061C, 0x061C),
    (0x115F, 0x1160),
    (0x17B4, 0x17B5),
    (0x180B, 0x180F),
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x206F),
    (0x3164, 0x3164),
    (0xFE00, 0xFE0F),
    (0xFEFF, 0xFEFF),
    (0xFFA0, 0xFFA0),
    (0xFFF0, 0xFFF8),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0000, 0xE0FFF),
]


def sha256_json(value: object) -> str:
    text = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def separator_ranges() -> Tuple[List[Tuple[int, int]], int]:
    points = []
    for cp in range(0x110000):
        if 0xD800 <= cp <= 0xDFFF:
            continue
        nfkc = unicodedata.normalize("NFKC", chr(cp))
        if any(t in nfkc for t in SEPARATOR_TARGETS):
            points.append(cp)
    ranges: List[Tuple[int, int]] = []
    for cp in points:
        if ranges and ranges[-1][1] + 1 == cp:
            ranges[-1] = (ranges[-1][0], cp)
        else:
            ranges.append((cp, cp))
    return ranges, len(points)


def ignorable_count() -> int:
    return sum(hi - lo + 1 for lo, hi in DEFAULT_IGNORABLE)


def ignorable_json() -> Dict[str, object]:
    return {
        "unicodeVersion": UNICODE_VERSION,
        "count": ignorable_count(),
        "ranges": [[lo, hi] for lo, hi in DEFAULT_IGNORABLE],
    }


def check_ignorable_ranges() -> None:
    """The pinned ranges are sorted, disjoint and not adjacent (each range is
    a maximal run)."""
    for (lo, hi), (nlo, _) in zip(DEFAULT_IGNORABLE, DEFAULT_IGNORABLE[1:]):
        if not lo <= hi < nlo - 1:
            raise SystemExit(f"ignorable ranges out of order near U+{lo:04X}")


def check_ucd(path: Path) -> None:
    """Derive Default_Ignorable_Code_Point from DerivedCoreProperties.txt and
    stop unless it equals the pinned ranges."""
    data = path.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    if digest != IGNORABLE_SOURCE_SHA256:
        raise SystemExit(
            f"{path}: SHA-256 {digest}, expected {IGNORABLE_SOURCE_SHA256} ({IGNORABLE_SOURCE})"
        )
    text = data.decode("utf-8")
    if not text.startswith(f"# DerivedCoreProperties-{UNICODE_VERSION}.txt"):
        raise SystemExit(f"{path}: not DerivedCoreProperties-{UNICODE_VERSION}.txt")
    points: List[Tuple[int, int]] = []
    for line in text.splitlines():
        fields = [f.strip() for f in line.split("#", 1)[0].split(";")]
        if len(fields) < 2 or fields[1] != "Default_Ignorable_Code_Point":
            continue
        lo, _, hi = fields[0].partition("..")
        points.append((int(lo, 16), int(hi or lo, 16)))
    points.sort()
    merged: List[Tuple[int, int]] = []
    for lo, hi in points:
        if merged and lo <= merged[-1][1] + 1:
            merged[-1] = (merged[-1][0], max(hi, merged[-1][1]))
        else:
            merged.append((lo, hi))
    if merged != DEFAULT_IGNORABLE:
        raise SystemExit(f"{path}: Default_Ignorable_Code_Point is {merged}, not the pinned ranges")
    print(f"ignorable: {path.name} matches the pinned ranges")


def write_ignorable(digest: str) -> None:
    out = []
    out.append("// Generated by scripts/gen_engagement_tables.py. Do not edit by hand.\n")
    out.append("//\n")
    out.append("// Unicode's Default_Ignorable_Code_Point: the characters that print as\n")
    out.append("// nothing, which a text may not start or end with (3.3.16, round 13\n")
    out.append("// F13-6). Inclusive ranges, sorted. Source: the Unicode Character Database\n")
    out.append(f"// file DerivedCoreProperties.txt, Unicode {UNICODE_VERSION}:\n")
    out.append(f"// {IGNORABLE_SOURCE}\n")
    out.append(f"// (SHA-256 {IGNORABLE_SOURCE_SHA256}).\n")
    out.append(f"// {len(DEFAULT_IGNORABLE)} ranges, {ignorable_count()} code points.\n\n")
    out.append(
        f'/// The Unicode version the set was taken from.\npub const UNICODE_VERSION: &str = "{UNICODE_VERSION}";\n'
    )
    out.append(
        f'/// The file the set was taken from.\npub const SOURCE: &str = "{IGNORABLE_SOURCE}";\n'
    )
    out.append(
        f'/// SHA-256 of that file.\npub const SOURCE_SHA256: &str = "{IGNORABLE_SOURCE_SHA256}";\n'
    )
    out.append(
        f"/// How many code points the set holds.\npub const COUNT: u32 = {ignorable_count()};\n"
    )
    out.append(
        f'/// SHA-256 of the set\'s JSON form (versions.json).\npub const SHA256: &str = "{digest}";\n\n'
    )
    out.append(
        "/// The set, as inclusive ranges of code points.\npub static RANGES: &[(u32, u32)] = &[\n"
    )
    for lo, hi in DEFAULT_IGNORABLE:
        out.append(f"    (0x{lo:04X}, 0x{hi:04X}),\n")
    out.append("];\n")
    IGNORABLE_RS.write_text("".join(out))


def canonical_v6(value: int) -> str:
    """RFC 5952 text, always in hex (Python writes IPv4-mapped addresses dotted)."""
    groups = [(value >> (112 - 16 * i)) & 0xFFFF for i in range(8)]
    best_at, best_len, i = -1, 0, 0
    while i < 8:
        if groups[i] == 0:
            j = i
            while j < 8 and groups[j] == 0:
                j += 1
            if j - i > best_len and j - i >= 2:
                best_at, best_len = i, j - i
            i = j
        else:
            i += 1
    if best_at < 0:
        return ":".join(f"{g:x}" for g in groups)
    head = ":".join(f"{g:x}" for g in groups[:best_at])
    tail = ":".join(f"{g:x}" for g in groups[best_at + best_len :])
    return head + "::" + tail


def canonical_text(address: ipaddress._BaseAddress) -> str:
    if address.version == 4:
        return str(address)
    return canonical_v6(int(address))


def net(text: str) -> ipaddress._BaseNetwork:
    n = ipaddress.ip_network(text, strict=True)
    canon = f"{canonical_text(n.network_address)}/{n.prefixlen}"
    if canon != text:
        raise SystemExit(f"{text!r} is not written in canonical form ({canon})")
    return n


def rust_prefix(text: str) -> str:
    n = net(text)
    family = 4 if n.version == 4 else 6
    return f"({family}, 0x{int(n.network_address):x}, {n.prefixlen})"


def special_json() -> Dict[str, object]:
    return {
        "profile": PROFILE,
        "classes": [{"class": c, "ranges": r} for c, r in SPECIAL_CLASSES],
        "forbidden": FORBIDDEN,
        "documentation": DOCUMENTATION,
        "carrying": [
            {"name": n, "prefix": p, "code": c, "embedding": e} for n, p, c, e in CARRYING
        ],
        "carryingExcept": ["::/128", "::1/128"],
    }


def metadata_json() -> Dict[str, object]:
    return {"version": CLOUD_METADATA_VERSION, "entries": CLOUD_METADATA}


def write_separators(ranges: List[Tuple[int, int]], count: int, digest: str) -> None:
    out = []
    out.append("// Generated by scripts/gen_engagement_tables.py. Do not edit by hand.\n")
    out.append("//\n")
    out.append("// Every code point whose NFKC form holds a full stop (U+002E) or a label\n")
    out.append("// separator (U+3002, U+FF0E, U+FF61), as inclusive ranges, sorted.\n")
    out.append(f"// Unicode {unicodedata.unidata_version}, {count} code points.\n\n")
    out.append(
        f'/// The Unicode version the set was derived from.\npub const UNICODE_VERSION: &str = "{unicodedata.unidata_version}";\n'
    )
    out.append(f"/// How many code points the set holds.\npub const COUNT: u32 = {count};\n")
    out.append(
        f'/// SHA-256 of the set\'s JSON form (versions.json).\npub const SHA256: &str = "{digest}";\n\n'
    )
    out.append(
        "/// The set, as inclusive ranges of code points.\npub static RANGES: &[(u32, u32)] = &[\n"
    )
    for lo, hi in ranges:
        out.append(f"    (0x{lo:04X}, 0x{hi:04X}),\n")
    out.append("];\n")
    SEPARATORS_RS.write_text("".join(out))


def write_tables(special_digest: str, metadata_digest: str) -> None:
    out = []
    out.append("// Generated by scripts/gen_engagement_tables.py. Do not edit by hand.\n")
    out.append("//\n")
    out.append("// The engagement grant's address tables, from the design record\n")
    out.append("// (docs/engagement/adr/001-engagement-grant.md, 3.3.3, 3.3.5 and 3.3.6).\n")
    out.append("// A prefix is (family, network address as an integer, length).\n\n")
    out.append(
        "/// A prefix: (family, network address as an integer, length).\npub type Block = (u8, u128, u8);\n\n"
    )
    out.append(f'/// The profile these tables belong to.\npub const PROFILE: &str = "{PROFILE}";\n')
    out.append(
        f'/// SHA-256 of the special-range table\'s JSON form (versions.json).\npub const SPECIAL_RANGES_SHA256: &str = "{special_digest}";\n'
    )
    out.append(
        f"/// The cloud metadata table's version.\npub const CLOUD_METADATA_VERSION: u32 = {CLOUD_METADATA_VERSION};\n"
    )
    out.append(
        f'/// SHA-256 of the cloud metadata table\'s JSON form (versions.json).\npub const CLOUD_METADATA_SHA256: &str = "{metadata_digest}";\n\n'
    )
    out.append("/// Special-range classes (3.3.5): token and ranges, in the record's order.\n")
    out.append("pub static SPECIAL: &[(&str, &[Block])] = &[\n")
    for cls, ranges in SPECIAL_CLASSES:
        out.append(f'    ("{cls}", &[{", ".join(rust_prefix(r) for r in ranges)}]),\n')
    out.append("];\n\n")
    out.append(
        "/// Ranges that are forbidden always (3.3.5).\npub static FORBIDDEN: &[Block] = &[\n"
    )
    for r in FORBIDDEN:
        out.append(f"    {rust_prefix(r)}, // {r}\n")
    out.append("];\n\n")
    out.append(
        "/// Documentation ranges, which need no acknowledgement (3.3.5).\npub static DOCUMENTATION: &[Block] = &[\n"
    )
    for r in DOCUMENTATION:
        out.append(f"    {rust_prefix(r)}, // {r}\n")
    out.append("];\n\n")
    out.append("/// IPv6 ranges that carry an IPv4 address (3.3.3), in the record's order:\n")
    out.append("/// name, prefix, refusal code, where the IPv4 address sits. The\n")
    out.append("/// IPv4-compatible range leaves out :: and ::1.\n")
    out.append("pub static CARRYING: &[(&str, Block, &str, &str)] = &[\n")
    for name, prefix, code, embedding in CARRYING:
        out.append(f'    ("{name}", {rust_prefix(prefix)}, "{code}", "{embedding}"), // {prefix}\n')
    out.append("];\n\n")
    out.append("/// The cloud metadata table (3.3.6): kind, value, the pinned addresses of a\n")
    out.append("/// name, and the public source.\n")
    out.append("pub static CLOUD_METADATA: &[(&str, &str, &[&str], &str)] = &[\n")
    for e in CLOUD_METADATA:
        addrs = ", ".join(f'"{a}"' for a in e.get("addresses", []))
        out.append(
            f'    (\n        "{e["kind"]}",\n        "{e["value"]}",\n        &[{addrs}],\n        "{e["source"]}",\n    ),\n'
        )
    out.append("];\n")
    TABLES_RS.write_text("".join(out))


def check_metadata() -> None:
    seen = set()
    for e in CLOUD_METADATA:
        value = str(e["value"])
        if value in seen:
            raise SystemExit(f"metadata entry {value!r} is listed twice")
        seen.add(value)
        if e["kind"] == "address":
            a = ipaddress.ip_address(value)
            if canonical_text(a) != value:
                raise SystemExit(f"metadata address {value!r} is not canonical ({a})")
            if "addresses" in e:
                raise SystemExit(f"metadata address {value!r} carries addresses")
        elif e["kind"] == "name":
            if value != value.lower() or not e.get("addresses"):
                raise SystemExit(f"metadata name {value!r} must be lower case with addresses")
            for a in e["addresses"]:
                if canonical_text(ipaddress.ip_address(a)) != a:
                    raise SystemExit(f"address {a!r} of {value!r} is not canonical")
        else:
            raise SystemExit(f"unknown metadata kind {e['kind']!r}")


# --------------------------------------------------------------------------
# The IANA comparison (read-only).
# --------------------------------------------------------------------------


def iana_rows(path: Path) -> List[Dict[str, str]]:
    with path.open(newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def clean_block(text: str) -> List[str]:
    out = []
    for part in text.split(","):
        part = part.strip()
        if " [" in part:
            part = part.split(" [", 1)[0]
        if part:
            out.append(part)
    return out


def ours() -> Dict[str, List[ipaddress._BaseNetwork]]:
    groups: Dict[str, List[ipaddress._BaseNetwork]] = {}
    for cls, ranges in SPECIAL_CLASSES:
        groups["class " + cls] = [net(r) for r in ranges]
    groups["forbidden"] = [net(r) for r in FORBIDDEN]
    groups["documentation"] = [net(r) for r in DOCUMENTATION]
    groups["carrying"] = [net(p) for _, p, _, _ in CARRYING]
    return groups


def covering(block: ipaddress._BaseNetwork) -> List[str]:
    hits = []
    for group, nets in ours().items():
        for n in nets:
            if n.version == block.version and (block.subnet_of(n) or n.subnet_of(block)):
                hits.append(f"{group} {n}")
    return hits


def compare_iana(folder: Path) -> Tuple[List[str], Dict[str, str]]:
    lines: List[str] = []
    files = {
        4: folder / "iana-ipv4-special-registry-1.csv",
        6: folder / "iana-ipv6-special-registry-1.csv",
    }
    listed = set()
    for path in files.values():
        for row in iana_rows(path):
            reach = (row.get("Globally Reachable") or "").strip()
            term = (row.get("Termination Date") or "").strip()
            for block_text in clean_block(row["Address Block"]):
                block = ipaddress.ip_network(block_text, strict=True)
                listed.add(block)
                hits = covering(block)
                status = f"globally reachable {reach or 'blank'}"
                if term and term != "N/A":
                    status += f", terminated {term}"
                if not hits:
                    lines.append(f"IANA {block} ({row['Name']}; {status}): not in the table")
                elif not any(
                    block.subnet_of(n)
                    for group, nets in ours().items()
                    for n in nets
                    if n.version == block.version
                ):
                    lines.append(
                        f"IANA {block} ({row['Name']}; {status}): only partly covered by "
                        + "; ".join(hits)
                    )
                elif reach.startswith("True") and not any(h.startswith("carrying") for h in hits):
                    lines.append(
                        f"IANA {block} ({row['Name']}; {status}): globally reachable, "
                        "but inside " + "; ".join(hits)
                    )
    for group, nets in ours().items():
        for n in nets:
            if n not in listed:
                lines.append(f"table {group} {n}: not an entry of the IANA registries")
    snapshot = {
        "ipv4Sha256": hashlib.sha256(files[4].read_bytes()).hexdigest(),
        "ipv6Sha256": hashlib.sha256(files[6].read_bytes()).hexdigest(),
    }
    return lines, snapshot


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument(
        "--iana", type=Path, help="folder holding one fetched copy of the IANA registries"
    )
    parser.add_argument("--iana-date", help="the date the registries were fetched, YYYY-MM-DD")
    parser.add_argument(
        "--ucd",
        type=Path,
        help=f"one fetched copy of DerivedCoreProperties.txt, Unicode {UNICODE_VERSION}",
    )
    args = parser.parse_args()

    # The core records one Unicode version: the separators are derived from
    # Python's unicodedata, and the ignorable set is pinned to the same one.
    if unicodedata.unidata_version != UNICODE_VERSION:
        raise SystemExit(
            f"Python's unicodedata is Unicode {unicodedata.unidata_version}; the core records "
            f"{UNICODE_VERSION}. Run this with a Python whose unicodedata is {UNICODE_VERSION}."
        )
    for _, ranges in SPECIAL_CLASSES:
        for r in ranges:
            net(r)
    check_metadata()
    check_ignorable_ranges()
    if args.ucd:
        check_ucd(args.ucd)

    ranges, count = separator_ranges()
    separators = {
        "unicodeVersion": unicodedata.unidata_version,
        "count": count,
        "ranges": [[lo, hi] for lo, hi in ranges],
    }
    sep_digest = sha256_json(separators)
    special_digest = sha256_json(special_json())
    metadata_digest = sha256_json(metadata_json())
    ignorable_digest = sha256_json(ignorable_json())
    write_separators(ranges, count, sep_digest)
    write_tables(special_digest, metadata_digest)
    write_ignorable(ignorable_digest)

    data = json.loads(VERSIONS.read_text()) if VERSIONS.exists() else {}
    data["profile"] = PROFILE
    data["separators"] = {
        "unicodeVersion": unicodedata.unidata_version,
        "count": count,
        "sha256": sep_digest,
    }
    data["defaultIgnorable"] = {
        "unicodeVersion": UNICODE_VERSION,
        "count": ignorable_count(),
        "ranges": len(DEFAULT_IGNORABLE),
        "sha256": ignorable_digest,
        "source": IGNORABLE_SOURCE,
        "sourceSha256": IGNORABLE_SOURCE_SHA256,
    }
    data["specialRanges"] = {"sha256": special_digest}
    data["cloudMetadata"] = {
        "version": CLOUD_METADATA_VERSION,
        "entries": len(CLOUD_METADATA),
        "sha256": metadata_digest,
    }
    if args.iana:
        lines, snapshot = compare_iana(args.iana)
        if not args.iana_date:
            raise SystemExit("--iana needs --iana-date")
        datetime.date.fromisoformat(args.iana_date)
        snapshot["date"] = args.iana_date
        data["ianaSpecialRegistries"] = snapshot
        print("Differences between the IANA special-purpose registries and the table:")
        for line in lines:
            print("  " + line)
    VERSIONS.parent.mkdir(parents=True, exist_ok=True)
    VERSIONS.write_text(json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n")
    print(
        f"separators: Unicode {unicodedata.unidata_version}, {count} code points in {len(ranges)} ranges"
    )
    print(
        f"ignorable: Unicode {UNICODE_VERSION}, {ignorable_count()} code points in "
        f"{len(DEFAULT_IGNORABLE)} ranges"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
