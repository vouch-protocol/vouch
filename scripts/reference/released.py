"""Record what the last release had, so the reference can mark what is newer.

    python3 scripts/reference/released.py py-v4.4.1 --next 4.5.0

It reads the reference data files as they were at that git tag and writes
``scripts/reference/released.json``: the release number, the number the next
release will carry, and the names each section had (commands and options,
policy keys, refusal reasons and codes, and the .NET, JVM and Swift members).

A refusal reason or code can be older than its line in the reference. So it
also reads the string literals of the code at that tag (Python, TypeScript,
Go and the wrappers), and counts a reason of today's reference as released
when one of those strings is that reason, and a code when one of them uses
that word. Python strings are read
with ``ast``, so a reason split over two lines still counts.

``--package NAME=VERSION`` records the released number of each package for
the page text, such as ``--package python=4.4.1``. A package left out is
shown as not released yet.

The generators read only that file, never git, so ``build_all.py --check``
works on a shallow checkout. Any entry whose name is missing from it gets
``"newIn": <next>`` and the website shows it as "new in <next>".

Run it after each Python release is tagged, then run build_all.py and commit.
"""

from __future__ import annotations

import argparse
import ast
import json
import re
import subprocess
from typing import Any, Dict, List, Set

from _common import DATA_DIR, REPO, released_names, render_json

OUT = REPO / "scripts" / "reference" / "released.json"
DATA = "website/src/app/reference/_data"


def _at(tag: str, name: str) -> Any:
    text = subprocess.run(
        ["git", "-C", str(REPO), "show", f"{tag}:{DATA}/{name}"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    return json.loads(text)


#: The code a release ships, read for its string literals.
_SOURCE_DIRS = ["vouch", "packages/sdk-ts/src", "go-sidecar", "sdks"]
_SOURCE_EXT = (".py", ".ts", ".go", ".cs", ".java", ".kt", ".swift")
#: Files whose strings are not refusals: tests, and the conformance tool,
#: whose check names (such as nonce_replay) were never a refusal code.
_NOT_REFUSALS = re.compile(
    r"(^|/)(tests?|__tests__)/|_test\.go$|\.test\.ts$|(^|/)vouch/tools/conformance\.py$"
)
#: A quoted literal in TypeScript, Go, C#, Java, Kotlin or Swift.
_QUOTED = re.compile(r'"((?:[^"\\\n]|\\.)*)"|\'((?:[^\'\\\n]|\\.)*)\'|`([^`]*)`')


def _git(*args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(REPO), *args], check=True, capture_output=True, text=True
    ).stdout


def _python_strings(text: str) -> Set[str]:
    try:
        tree = ast.parse(text)
    except SyntaxError:
        return set()
    return {
        node.value
        for node in ast.walk(tree)
        if isinstance(node, ast.Constant) and isinstance(node.value, str)
    }


def source_strings(tag: str) -> Set[str]:
    """Every string literal in the code the release at ``tag`` shipped."""
    out: Set[str] = set()
    for path in _git("ls-tree", "-r", "--name-only", tag, "--", *_SOURCE_DIRS).splitlines():
        if not path.endswith(_SOURCE_EXT) or _NOT_REFUSALS.search(path):
            continue
        text = _git("show", f"{tag}:{path}")
        if path.endswith(".py"):
            out |= _python_strings(text)
        else:
            for match in _QUOTED.finditer(text):
                out.add(next(g for g in match.groups() if g is not None))
    return out


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("tag", help="The release tag, such as py-v4.4.1")
    parser.add_argument("--next", required=True, help="The next release number, such as 4.5.0")
    parser.add_argument(
        "--package",
        action="append",
        default=[],
        metavar="NAME=VERSION",
        help="A package's released number, such as python=4.4.1 (repeatable)",
    )
    args = parser.parse_args()
    packages = dict(item.split("=", 1) for item in args.package)
    release = args.tag.rsplit("-v", 1)[-1]
    names: Dict[str, List[str]] = {}
    for section, file in [
        ("cli", "cli.json"),
        ("policy", "policy.json"),
        ("refusals", "refusals.json"),
        ("sdks", "sdks.json"),
    ]:
        for key, values in released_names(section, _at(args.tag, file)).items():
            names[key] = sorted(values)
    # Reasons and codes the code at the tag already held count as released.
    strings = source_strings(args.tag)
    today = json.loads((DATA_DIR / "refusals.json").read_text(encoding="utf-8"))
    joined = "\n".join(sorted(strings))
    for key, values in released_names("refusals", today).items():
        if key == "refusals.codes":
            # A code is one word. It counts when the code at the tag used that
            # word in any string, such as "scope_exceeds_parent:time".
            held = {v for v in values if re.search(rf"(?<!\w){re.escape(v)}(?!\w)", joined)}
        else:
            held = values & strings
        names[key] = sorted(set(names.get(key, [])) | held)
    document = {
        "release": release,
        "next": args.next,
        "tag": args.tag,
        "packages": packages,
        "names": names,
    }
    OUT.write_text(render_json(document), encoding="utf-8")
    print(f"{OUT.relative_to(REPO)}: {release}, next {args.next}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
