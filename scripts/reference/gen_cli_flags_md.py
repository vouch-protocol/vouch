"""Generate the knowledge-base page that says when to use each command-line flag.

Reads the same data as the website's command-line reference (the ``vouch``
parser plus ``vouch/cli/_use_when.py``) and writes one Markdown page. The same
page goes to the Claude skill and to the website agent's knowledge folder.

    python3 scripts/reference/gen_cli_flags_md.py [--check]
"""

from __future__ import annotations

import os
import sys
from typing import Any, Dict, List

from _common import REPO, check_style, write_or_check

TARGETS = [
    REPO / "claude-skill" / "skills" / "vouch-protocol" / "reference" / "cli-flags.md",
    REPO / "website-agent" / "backend" / "knowledge" / "cli-flags.md",
]

TITLE = "Command-line flags: when to use each one"

INTRO = (
    "Every flag of the `vouch` command-line tool, with a short note on when you would "
    "reach for it, a real case, and the catch where there is one. For what each flag "
    "is and its default, see the command-line reference at "
    "https://vouch-protocol.org/reference/cli/."
)


def _line(option: Dict[str, Any]) -> str:
    return f"- `{option['name']}`: {option['useWhen']}"


def render(data: Dict[str, Any]) -> str:
    """The page text for the generated command-line data."""
    out: List[str] = [f"# {TITLE}", "", INTRO, ""]
    sections = [("vouch (flags for every command)", data["globalOptions"])]
    sections += [(f"vouch {c['path']}", c["options"]) for c in data["commands"]]
    for heading, options in sections:
        lines = [_line(o) for o in options if o.get("useWhen")]
        if not lines:
            continue
        out += [f"## {heading}", "", *lines, ""]
    return "\n".join(out).rstrip("\n") + "\n"


def main() -> int:
    from gen_cli import build

    check = "--check" in sys.argv[1:]
    text = render(build())
    check_style([text], "cli-flags.md")
    status = 0
    for path in TARGETS:
        fresh = write_or_check(path, text, check)
        rel = os.path.relpath(path, REPO)
        if check and not fresh:
            print(
                f"{rel} is out of date: run python3 scripts/reference/build_all.py", file=sys.stderr
            )
            status = 1
        else:
            print(f"{rel}: {'up to date' if fresh else 'written'}")
    return status


if __name__ == "__main__":
    raise SystemExit(main())
