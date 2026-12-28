#!/usr/bin/env python3
"""
Changelog entries, one file per change.

Each change adds a small file to changelog.d/, such as
changelog.d/key-file-signer.md, in place of an edit to CHANGELOG.md. Two pull
requests then never edit the same lines, so they never clash. The first line
of the file names the section it goes under, the rest is the bullet:

    Fixed
    - **The signer reads a key file with a BOM.** It used to stop with ...

The section is one of the names in SECTIONS. The bullet may leave out the
leading "- ", and it may hold sub-bullets and wrap over several lines.

At release time this script folds every file into CHANGELOG.md, then deletes
the files. The Unreleased part becomes the release: each entry goes at the end
of its section, in order of file name, and a section the release does not have
yet is added in the usual order. An empty Unreleased heading stays on top.

    python scripts/changelog/gather.py 4.4.2                 # at release time
    python scripts/changelog/gather.py 4.4.2 --date 2027-01-05
    python scripts/changelog/gather.py --check               # every file is well formed
    python scripts/changelog/gather.py --check --base HEAD^1 # and Unreleased is unchanged

--check --base is what a pull request runs: it fails when CHANGELOG.md's
Unreleased part differs from the one in the base commit. A release branch
(release/...) skips it.
"""

from __future__ import annotations

import argparse
import datetime
import difflib
import re
import subprocess
import sys
from pathlib import Path
from typing import List, Optional, Sequence, Tuple

ROOT = Path(__file__).resolve().parents[2]
CHANGELOG = "CHANGELOG.md"
FOLDER = "changelog.d"
README = "README.md"
UNRELEASED = "## [Unreleased]"

# The sections an entry can go under, in the order a release lists them.
SECTIONS = ("Upgrading", "Added", "Changed", "Removed", "Security-relevant behaviour", "Fixed")

NumberedLines = List[Tuple[int, str]]


class FragmentError(ValueError):
    """A changelog.d file that cannot be folded in, with the reason."""


def fragment_paths(root: Path = ROOT) -> List[Path]:
    """Every entry file in changelog.d, in order of file name (README.md is the
    folder's own guide, not an entry)."""
    folder = root / FOLDER
    if not folder.is_dir():
        return []
    return sorted(p for p in folder.iterdir() if p.is_file() and p.name != README)


def read_fragment(path: Path) -> Tuple[str, NumberedLines]:
    """The section a file names and its bullet lines, as they go into
    CHANGELOG.md, each with its line number in the file."""
    if path.suffix != ".md":
        raise FragmentError(f"{path.name}: an entry file ends in .md")
    lines = path.read_text(encoding="utf-8").splitlines()
    section = lines[0].strip() if lines else ""
    if section not in SECTIONS:
        raise FragmentError(
            f"{path.name}: the first line names the section, one of "
            + ", ".join(SECTIONS)
            + f" (it says {section!r})"
        )
    body = [(n, line.rstrip()) for n, line in enumerate(lines[1:], 2)]
    while body and not body[0][1].strip():
        body.pop(0)
    while body and not body[-1][1].strip():
        body.pop()
    if not body:
        raise FragmentError(f"{path.name}: write the bullet under the section line")
    for n, line in body:
        if line.lstrip().startswith("#"):
            raise FragmentError(
                f"{path.name}:{n}: holds a heading; an entry is a bullet under its section"
            )
    if not body[0][1].startswith("- "):
        n, first = body[0]
        body = [(n, "- " + first.lstrip())] + [
            (m, "  " + line if line.strip() else line) for m, line in body[1:]
        ]
    return section, body


def check_fragments(root: Path = ROOT) -> List[str]:
    """What is wrong with the entry files, if anything."""
    problems = []
    for path in fragment_paths(root):
        try:
            read_fragment(path)
        except FragmentError as e:
            problems.append(f"{FOLDER}/{e}")
    return problems


def unreleased(text: str) -> str:
    """The Unreleased part of a changelog: its heading up to the next release."""
    lines = text.splitlines()
    try:
        start = lines.index(UNRELEASED)
    except ValueError:
        return ""
    end = next((i for i in range(start + 1, len(lines)) if lines[i].startswith("## ")), len(lines))
    return "\n".join(lines[start:end]).rstrip() + "\n"


def _matches(heading: str, section: str) -> bool:
    return heading == section or (section == "Upgrading" and heading.startswith("Upgrading"))


def _rank(heading: str) -> Optional[int]:
    for i, name in enumerate(SECTIONS):
        if _matches(heading, name):
            return i
    return None


def _trim(lines: List[str]) -> List[str]:
    while lines and not lines[-1].strip():
        lines.pop()
    return lines


def fold(text: str, entries: Sequence[Tuple[str, List[str]]], version: str, date: str) -> str:
    """``text`` with its Unreleased part made into release ``version`` and each
    entry (section, bullet lines) put at the end of its section."""
    lines = text.splitlines()
    if UNRELEASED not in lines:
        raise FragmentError(f"{CHANGELOG} has no {UNRELEASED!r} heading")
    start = lines.index(UNRELEASED)
    end = next((i for i in range(start + 1, len(lines)) if lines[i].startswith("## ")), len(lines))
    part = lines[start + 1 : end]

    # The text before the first section, then each section with its lines.
    first = next((i for i, line in enumerate(part) if line.startswith("### ")), len(part))
    preamble = _trim(part[:first])
    sections: List[Tuple[str, List[str]]] = []
    for line in part[first:]:
        if line.startswith("### "):
            sections.append((line[4:].strip(), []))
        else:
            sections[-1][1].append(line)

    for section, bullet in entries:
        target = [i for i, (heading, _) in enumerate(sections) if _matches(heading, section)]
        if target:
            body = sections[target[-1]][1]
            _trim(body)
            body.extend([""] if not body else [])
            body.extend(bullet)
            continue
        rank = SECTIONS.index(section)
        at = next(
            (
                i
                for i, (heading, _) in enumerate(sections)
                if _rank(heading) is not None and _rank(heading) > rank
            ),
            len(sections),
        )
        sections.insert(at, (section, [""] + list(bullet)))

    if not preamble and not any(_trim(list(body)) for _, body in sections):
        raise FragmentError(
            f"nothing to release: {UNRELEASED} is empty and {FOLDER} has no entries"
        )

    release = [UNRELEASED, "", f"## [{version}] - {date}", ""]
    while preamble and not preamble[0].strip():
        preamble.pop(0)
    if preamble:
        release += preamble + [""]
    for heading, body in sections:
        release += [f"### {heading}"] + _trim(body) + [""]
    out = lines[:start] + release + lines[end:]
    return "\n".join(out).rstrip() + "\n"


def gather(version: str, date: str, root: Path = ROOT) -> List[Path]:
    """Fold every entry file into CHANGELOG.md as release ``version``, then
    delete the files. Returns the files folded in."""
    paths = fragment_paths(root)
    entries = []
    for path in paths:
        section, body = read_fragment(path)
        entries.append((section, [line for _, line in body]))
    changelog = root / CHANGELOG
    changelog.write_text(
        fold(changelog.read_text(encoding="utf-8"), entries, version, date), encoding="utf-8"
    )
    for path in paths:
        path.unlink()
    return paths


def check_unreleased(base: str, root: Path = ROOT) -> List[str]:
    """A message when CHANGELOG.md's Unreleased part differs from ``base``'s."""
    before = subprocess.run(
        ["git", "show", f"{base}:{CHANGELOG}"],
        cwd=root,
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    now = (root / CHANGELOG).read_text(encoding="utf-8")
    old, new = unreleased(before), unreleased(now)
    if old == new:
        return []
    diff = difflib.unified_diff(
        old.splitlines(), new.splitlines(), "Unreleased before", "Unreleased now", lineterm=""
    )
    shown = [line[:160] for line in list(diff)[2:14]]
    return [
        "This pull request edits the Unreleased part of CHANGELOG.md.",
        "Put your entry in a new file in changelog.d/ instead, such as",
        "changelog.d/<your-branch>.md: the first line names the section ("
        + ", ".join(SECTIONS)
        + "),",
        "and the rest is the bullet. changelog.d/README.md shows an example.",
        "The release gathers these files into CHANGELOG.md, so pull requests",
        "never clash there. Leave the Unreleased part as it is on main.",
        "",
        "What changed:",
        *shown,
    ]


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[1].strip())
    ap.add_argument("version", nargs="?", help="the release, such as 4.4.2")
    ap.add_argument("--date", help="the release date, YYYY-MM-DD (default: today)")
    ap.add_argument("--check", action="store_true", help="check the entry files, change nothing")
    ap.add_argument("--base", help="with --check: the commit whose Unreleased part must match")
    args = ap.parse_args(argv)

    if args.check:
        problems = check_fragments()
        if args.base:
            problems += check_unreleased(args.base)
        for p in problems:
            print(p)
        if problems:
            return 1
        print(f"{len(fragment_paths())} changelog entries, each in its own file")
        return 0

    if not args.version or not re.fullmatch(r"\d+\.\d+\.\d+", args.version):
        ap.error("give the release number, such as 4.4.2")
    date = args.date or datetime.date.today().isoformat()
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", date):
        ap.error("give the date as YYYY-MM-DD")
    try:
        folded = gather(args.version, date)
    except FragmentError as e:
        print(e)
        return 1
    print(f"folded {len(folded)} entries into {CHANGELOG} as {args.version}; the files are deleted")
    return 0


if __name__ == "__main__":
    sys.exit(main())
