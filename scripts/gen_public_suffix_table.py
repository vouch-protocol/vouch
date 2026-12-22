#!/usr/bin/env python3
"""
Turn one pinned copy of the Public Suffix List into the Rust table the
engagement grant reads (docs/engagement/adr/001-engagement-grant.md, 3.3.2
and 3.11).

The list is data, fetched once from its official repository at the commit
pinned below and kept outside this repository:

    gh api "repos/publicsuffix/list/contents/public_suffix_list.dat?ref=<commit>" \
        -H "Accept: application/vnd.github.raw" > <new empty folder>/public_suffix_list.dat

    python -I scripts/gen_public_suffix_table.py <that folder>/public_suffix_list.dat

The script refuses a file whose SHA-256 is not the pinned one, so an update is
a deliberate change to the three constants below, a core release, and
regenerated vectors.

It writes:

- core/vouch-core/src/engagement/names/public_suffix_table.rs: every rule as
  an A-label key with flags (normal, wildcard or exception rule, each with its
  section), plus two flags per name: a rule exactly one label below it, and a
  rule at any depth below it. The file holds the list's data, so it keeps the
  list's license, MPL-2.0, with its header. That license is file-level; the
  rest of the core stays Apache-2.0.
- test-vectors/engagement-grant/public-suffix.json: lookups computed here, by
  a separate Python reading of the list algorithm, for a fixed sample of names,
  so the Rust table and every later language can be checked against it.
- the publicSuffixList entry of test-vectors/engagement-grant/versions.json.

Non-ASCII rules become A-labels. Each must convert the same way under
IDNA2008, UTS 46 (non-transitional) and IDNA 2003, and hold no deviation
character; otherwise the script stops. This script itself is Apache-2.0.
"""

from __future__ import annotations

import encodings.idna
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import idna

PINNED_COMMIT = "d729554e29b6cf14f822b83daea8bcfd79b81df3"
PINNED_COMMIT_TIME = "2026-12-21T22:43:22Z"
PINNED_SHA256 = "c9a9817dacf6d7c9b1a7032a506028a5c075b73b9a6800a3bf88ef09aa5301ef"

ROOT = Path(__file__).resolve().parents[1]
TABLE = ROOT / "core/vouch-core/src/engagement/names/public_suffix_table.rs"
VECTORS = ROOT / "test-vectors/engagement-grant"

NORMAL = 0x01
NORMAL_PRIVATE = 0x02
WILDCARD = 0x04
WILDCARD_PRIVATE = 0x08
EXCEPTION = 0x10
EXCEPTION_PRIVATE = 0x20
ONE_BELOW = 0x40
ANY_BELOW = 0x80

DEVIATIONS = {"\u00df", "\u03c2", "\u200c", "\u200d"}
LDH = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")


def version_line(commit_time: str) -> str:
    """The list's VERSION-line form of a UTC time: 2026-12-01_09-15-31_UTC."""
    m = re.fullmatch(r"(\d{4}-\d{2}-\d{2})T(\d{2}):(\d{2}):(\d{2})Z", commit_time)
    if not m:
        raise SystemExit(f"commit time {commit_time!r} is not YYYY-MM-DDTHH:MM:SSZ")
    return f"{m.group(1)}_{m.group(2)}-{m.group(3)}-{m.group(4)}_UTC"


def a_label(label: str, rule: str) -> str:
    """One label of a rule as it goes in the table."""
    if label.isascii():
        low = label
        if low != low.lower():
            raise SystemExit(f"rule {rule!r}: label {label!r} is not lower case")
        if not low.startswith("xn--"):
            if not LDH.match(low):
                raise SystemExit(f"rule {rule!r}: label {label!r} is not a host label")
            return low
        u = low[4:].encode("ascii").decode("punycode")
    else:
        u = label
    if DEVIATIONS & set(u):
        raise SystemExit(f"rule {rule!r}: label {u!r} holds a deviation character")
    try:
        idna2008 = idna.encode(u, uts46=False).decode("ascii")
        uts46 = idna.encode(u, uts46=True, transitional=False).decode("ascii")
        idna2003 = encodings.idna.ToASCII(u).decode("ascii").lower()
    except (idna.IDNAError, UnicodeError) as exc:
        raise SystemExit(f"rule {rule!r}: label {u!r} does not convert: {exc}")
    if not (idna2008 == uts46 == idna2003):
        raise SystemExit(
            f"rule {rule!r}: label {u!r} converts differently: "
            f"IDNA2008 {idna2008}, UTS 46 {uts46}, IDNA 2003 {idna2003}"
        )
    if label.isascii() and idna2008 != label:
        raise SystemExit(f"rule {rule!r}: A-label {label!r} is not canonical")
    return idna2008


def read_rules(text: str) -> List[Tuple[str, str, bool]]:
    """(kind, A-label key, private) for every rule, in file order."""
    rules: List[Tuple[str, str, bool]] = []
    section: Optional[str] = None
    for raw in text.splitlines():
        line = raw.strip()
        if line == "// ===BEGIN ICANN DOMAINS===":
            section = "icann"
            continue
        if line == "// ===BEGIN PRIVATE DOMAINS===":
            section = "private"
            continue
        if line in ("// ===END ICANN DOMAINS===", "// ===END PRIVATE DOMAINS==="):
            section = None
            continue
        if not line or line.startswith("//"):
            continue
        if section is None:
            raise SystemExit(f"rule {line!r} lies outside both sections")
        rule = line.split()[0]
        if rule.startswith("!"):
            kind, body = "exception", rule[1:]
        elif rule.startswith("*."):
            kind, body = "wildcard", rule[2:]
        else:
            kind, body = "normal", rule
        if "*" in body or "!" in body or not body:
            raise SystemExit(f"rule {rule!r} has a wildcard or mark the table cannot hold")
        key = ".".join(a_label(label, rule) for label in body.split("."))
        if kind == "exception" and "." not in key:
            raise SystemExit(f"exception rule {rule!r} has one label")
        rules.append((kind, key, section == "private"))
    return rules


def build_flags(rules: List[Tuple[str, str, bool]]) -> Dict[str, int]:
    flags: Dict[str, int] = {}
    seen = set()
    for kind, key, private in rules:
        if (kind, key) in seen:
            raise SystemExit(f"rule {kind} {key!r} is listed twice")
        seen.add((kind, key))
        bit = {"normal": NORMAL, "wildcard": WILDCARD, "exception": EXCEPTION}[kind]
        priv = {
            "normal": NORMAL_PRIVATE,
            "wildcard": WILDCARD_PRIVATE,
            "exception": EXCEPTION_PRIVATE,
        }[kind]
        flags[key] = flags.get(key, 0) | bit | (priv if private else 0)
    for kind, key, _ in rules:
        # The rule's own position: a wildcard rule "*.b.c" sits one label below "b.c".
        labels = key.split(".")
        position = ["*"] + labels if kind == "wildcard" else labels
        parent = ".".join(position[1:])
        if parent:
            flags[parent] = flags.get(parent, 0) | ONE_BELOW
        for i in range(1, len(position)):
            ancestor = ".".join(position[i:])
            flags[ancestor] = flags.get(ancestor, 0) | ANY_BELOW
    exceptions = sorted(k for kind, k, _ in rules if kind == "exception")
    for a in exceptions:
        for b in exceptions:
            if a != b and a.endswith("." + b):
                raise SystemExit(f"exception rules {a!r} and {b!r} nest")
    return flags


# --------------------------------------------------------------------------
# A separate Python reading of the list algorithm, for the vector file.
# --------------------------------------------------------------------------


class Psl:
    def __init__(self, rules: List[Tuple[str, str, bool]]):
        self.normal: Dict[str, bool] = {}
        self.wildcard: Dict[str, bool] = {}
        self.exception: Dict[str, bool] = {}
        for kind, key, private in rules:
            getattr(self, kind)[key] = private
        # Rule positions by their last label, so a scan reads only one TLD's rules.
        self.positions: Dict[str, List[List[str]]] = {}
        for kind, key, _ in rules:
            labels = key.split(".")
            position = ["*"] + labels if kind == "wildcard" else labels
            self.positions.setdefault(position[-1], []).append(position)

    def prevailing(self, name: str) -> Tuple[int, str]:
        """(labels of the public suffix, section of the prevailing rule).

        The section is "icann" or "private", or "implicit" when no rule
        matched and the implicit "*" rule prevails. When two rules with the
        most labels tie, the section is "private" if either is.
        """
        labels = name.split(".")
        n = len(labels)
        matches: List[Tuple[int, bool, str]] = []
        for k in range(1, n + 1):
            suffix = ".".join(labels[n - k :])
            if suffix in self.normal:
                matches.append((k, self.normal[suffix], "normal"))
            if suffix in self.exception:
                matches.append((k, self.exception[suffix], "exception"))
            if k < n and suffix in self.wildcard:
                matches.append((k + 1, self.wildcard[suffix], "wildcard"))
        exceptions = [m for m in matches if m[2] == "exception"]
        if exceptions:
            k, private, _ = max(exceptions, key=lambda m: m[0])
            return k - 1, "private" if private else "icann"
        if not matches:
            return 1, "implicit"
        top = max(m[0] for m in matches)
        private = any(m[1] for m in matches if m[0] == top)
        return top, "private" if private else "icann"

    def is_public_suffix(self, name: str) -> bool:
        return self.prevailing(name)[0] == len(name.split("."))

    def section(self, name: str) -> Optional[str]:
        if not self.is_public_suffix(name):
            return None
        return self.prevailing(name)[1]

    def rule_below(self, name: str, exactly_one: bool) -> bool:
        mine = name.split(".")
        for position in self.positions.get(mine[-1], []):
            extra = len(position) - len(mine)
            if extra <= 0 or position[extra:] != mine:
                continue
            if not exactly_one or extra == 1:
                return True
        return False

    def at_or_under_private(self, name: str) -> bool:
        labels = name.split(".")
        for i in range(len(labels)):
            if self.section(".".join(labels[i:])) == "private":
                return True
        return False


def sample_names(rules: List[Tuple[str, str, bool]], psl: Psl) -> List[str]:
    fixed = [
        "co.uk",
        "example.co.uk",
        "a.example.co.uk",
        "uk",
        "kawasaki.jp",
        "x.kawasaki.jp",
        "city.kawasaki.jp",
        "a.city.kawasaki.jp",
        "ck",
        "x.ck",
        "www.ck",
        "a.www.ck",
        "com",
        "example.com",
        "a.example.com",
        "github.io",
        "foo.github.io",
        "a.foo.github.io",
        "amazonaws.com",
        "s3.amazonaws.com",
        "bucket.s3.amazonaws.com",
        "internal",
        "example.internal",
        "metadata.google.internal",
        "example",
        "test.example",
        "example.test",
        "xn--55qx5d.cn",
        "example.xn--55qx5d.cn",
    ]
    names = []
    seen = set()
    for name in fixed:
        if name not in seen:
            seen.add(name)
            names.append(name)
    ordered = sorted({key for _, key, _ in rules})
    for key in ordered:
        digest = hashlib.sha256(key.encode()).digest()
        if digest[0] >= 6:  # a fixed sample of about one rule in forty
            continue
        for name in (key, "x." + key, "y.x." + key, key.split(".", 1)[-1]):
            if name not in seen:
                seen.add(name)
                names.append(name)
    return names


def pick_examples(rules: List[Tuple[str, str, bool]], psl: Psl) -> Dict[str, str]:
    """Names the vector plan asks stage 4 to pick from the pinned list."""
    wildcard = sorted(
        key for kind, key, _ in rules if kind == "wildcard" and not psl.is_public_suffix(key)
    )
    private_below = sorted(
        {
            key.split(".", 1)[1]
            for kind, key, private in rules
            if kind == "normal"
            and private
            and "." in key
            and not psl.is_public_suffix(key.split(".", 1)[1])
            and not psl.at_or_under_private(key.split(".", 1)[1])
        }
    )
    if not wildcard or not private_below:
        raise SystemExit("the pinned list has no example for the vector plan")
    return {
        "singleLevelOverWildcardRule": "kawasaki.jp" if "kawasaki.jp" in wildcard else wildcard[0],
        "singleLevelOverPrivateRule": "amazonaws.com"
        if "amazonaws.com" in private_below
        else private_below[0],
    }


def rust_table(flags: Dict[str, int], version: str, sha256: str) -> str:
    keys = sorted(flags, key=lambda k: k.encode("ascii"))
    blob_parts: List[str] = []
    offsets: List[int] = []
    at = 0
    for key in keys:
        offsets.append(at)
        blob_parts.append(key)
        at += len(key)
    offsets.append(at)
    blob = "".join(blob_parts)
    out: List[str] = []
    out.append("// This Source Code Form is subject to the terms of the Mozilla Public\n")
    out.append("// License, v. 2.0. If a copy of the MPL was not distributed with this\n")
    out.append("// file, You can obtain one at https://mozilla.org/MPL/2.0/.\n")
    out.append("//\n")
    out.append("// The Public Suffix List (https://publicsuffix.org/), as data for the\n")
    out.append("// engagement grant of Vouch Protocol. Generated by\n")
    out.append("// scripts/gen_public_suffix_table.py\n")
    out.append("// from public_suffix_list.dat at commit\n")
    out.append(f"// {PINNED_COMMIT} ({version}),\n")
    out.append(f"// SHA-256 {sha256}. Do not edit by hand.\n")
    out.append("//\n")
    out.append("// Each key is a rule or a name with a rule below it, in A-label form; keys are\n")
    out.append("// byte-sorted. Key i is KEYS[OFFSETS[i]..OFFSETS[i + 1]], with FLAGS[i].\n\n")
    out.append(
        f'/// The list\'s version, in its VERSION-line form.\npub const VERSION: &str = "{version}";\n'
    )
    out.append(
        f'/// The pinned commit of the list\'s repository.\npub const COMMIT: &str = "{PINNED_COMMIT}";\n'
    )
    out.append(
        f'/// SHA-256 of the pinned public_suffix_list.dat.\npub const SHA256: &str = "{sha256}";\n\n'
    )
    for name, value in (
        ("NORMAL", NORMAL),
        ("NORMAL_PRIVATE", NORMAL_PRIVATE),
        ("WILDCARD", WILDCARD),
        ("WILDCARD_PRIVATE", WILDCARD_PRIVATE),
        ("EXCEPTION", EXCEPTION),
        ("EXCEPTION_PRIVATE", EXCEPTION_PRIVATE),
        ("ONE_BELOW", ONE_BELOW),
        ("ANY_BELOW", ANY_BELOW),
    ):
        out.append(f"pub const {name}: u8 = 0x{value:02x};\n")
    out.append(f"\n/// Number of keys.\npub const LEN: usize = {len(keys)};\n\n")
    out.append("/// Every key, one after another.\n")
    out.append("pub static KEYS: &str = concat!(\n")
    line = ""
    for part in blob_parts:
        if len(line) + len(part) > 88:
            out.append(f'    "{line}",\n')
            line = ""
        line += part
    if line:
        out.append(f'    "{line}",\n')
    out.append(");\n\n")
    out.append(
        f"/// Where each key starts in KEYS, then the end.\npub static OFFSETS: [u32; {len(offsets)}] = [\n"
    )
    for i in range(0, len(offsets), 12):
        out.append("    " + ", ".join(str(x) for x in offsets[i : i + 12]) + ",\n")
    out.append("];\n\n")
    out.append(f"/// The flags of each key.\npub static FLAGS: [u8; {len(keys)}] = [\n")
    values = [flags[k] for k in keys]
    for i in range(0, len(values), 16):
        out.append("    " + ", ".join(str(x) for x in values[i : i + 16]) + ",\n")
    out.append("];\n")
    assert blob == "".join(blob_parts)
    return "".join(out)


def update_versions(entry: Dict[str, object]) -> None:
    path = VECTORS / "versions.json"
    data = json.loads(path.read_text()) if path.exists() else {}
    data["publicSuffixList"] = entry
    path.write_text(json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n")


def main(argv: List[str]) -> int:
    if len(argv) != 2:
        print(__doc__)
        return 2
    raw = Path(argv[1]).read_bytes()
    sha256 = hashlib.sha256(raw).hexdigest()
    if sha256 != PINNED_SHA256:
        raise SystemExit(f"the list's SHA-256 is {sha256}, not the pinned {PINNED_SHA256}")
    version = version_line(PINNED_COMMIT_TIME)
    rules = read_rules(raw.decode("utf-8"))
    flags = build_flags(rules)
    psl = Psl(rules)

    # The Python reading and the flags must agree on every key.
    for key, value in flags.items():
        if bool(value & ONE_BELOW) != psl.rule_below(key, True):
            raise SystemExit(f"one-below flag disagrees for {key!r}")
        if bool(value & ANY_BELOW) != psl.rule_below(key, False):
            raise SystemExit(f"any-below flag disagrees for {key!r}")

    table = rust_table(flags, version, sha256)
    TABLE.parent.mkdir(parents=True, exist_ok=True)
    TABLE.write_text(table)

    cases = []
    for name in sample_names(rules, psl):
        ps_labels, _ = psl.prevailing(name)
        cases.append(
            {
                "name": name,
                "publicSuffix": ".".join(name.split(".")[-ps_labels:]),
                "isPublicSuffix": psl.is_public_suffix(name),
                "section": psl.section(name),
                "ruleOneLabelBelow": psl.rule_below(name, True),
                "ruleBelow": psl.rule_below(name, False),
                "atOrUnderPrivateSuffix": psl.at_or_under_private(name),
            }
        )
    VECTORS.mkdir(parents=True, exist_ok=True)
    doc = {
        "description": (
            "Public Suffix List lookups for a fixed sample of names, computed by the "
            "Python reading of the list algorithm in scripts/gen_public_suffix_table.py. "
            "publicSuffix is the suffix the prevailing rule gives; section is the "
            "prevailing rule's section when the name is itself a public suffix; "
            "ruleOneLabelBelow and ruleBelow say whether a rule (normal, wildcard or "
            "exception) sits exactly one label, or any number of labels, below the name; "
            "atOrUnderPrivateSuffix says whether the name or one of its ancestors is a "
            'public suffix by a private-section rule. A section of "implicit" means no '
            'rule matched and the implicit "*" rule prevails.'
        ),
        "version": version,
        "examples": pick_examples(rules, psl),
        "cases": cases,
    }
    (VECTORS / "public-suffix.json").write_text(
        json.dumps(doc, indent=1, ensure_ascii=False) + "\n"
    )

    update_versions(
        {
            "commit": PINNED_COMMIT,
            "commitTime": PINNED_COMMIT_TIME,
            "version": version,
            "sha256": sha256,
            "rules": len(rules),
            "keys": len(flags),
            "source": "https://github.com/publicsuffix/list/blob/"
            + PINNED_COMMIT
            + "/public_suffix_list.dat",
            "license": "MPL-2.0",
        }
    )
    print(
        f"{len(rules)} rules, {len(flags)} keys, table {len(table)} bytes, {len(cases)} vector cases"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
