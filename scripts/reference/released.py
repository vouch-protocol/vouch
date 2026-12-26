"""Record what the last release had, so the reference can mark what is newer.

    python3 scripts/reference/released.py py-v4.4.1 --next 4.5.0

It reads the reference data files as they were at that git tag and writes
``scripts/reference/released.json``: the release number, the number the next
release will carry, and the names each section had (commands and options,
policy keys, refusal reasons and codes, and the .NET, JVM and Swift members).

The generators read only that file, never git, so ``build_all.py --check``
works on a shallow checkout. Any entry whose name is missing from it gets
``"newIn": <next>`` and the website shows it as "new in <next>".

Run it after each Python release is tagged, then run build_all.py and commit.
"""

from __future__ import annotations

import argparse
import json
import subprocess
from typing import Any, Dict, List

from _common import REPO, released_names, render_json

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


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("tag", help="The release tag, such as py-v4.4.1")
    parser.add_argument("--next", required=True, help="The next release number, such as 4.5.0")
    args = parser.parse_args()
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
    document = {"release": release, "next": args.next, "tag": args.tag, "names": names}
    OUT.write_text(render_json(document), encoding="utf-8")
    print(f"{OUT.relative_to(REPO)}: {release}, next {args.next}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
