"""Shared helpers for the developer reference generators.

Every generator reads the code (or a file the code ships), builds one JSON
document, and writes it under ``website/src/app/reference/_data/``. The
website pages import those files. Run ``python3 scripts/reference/build_all.py``
to regenerate everything, or ``--check`` to fail when a file is stale.

Only the standard library is used here, plus the repository's own ``vouch``
package where a generator reads the Python reference implementation.
"""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Set

REPO = Path(__file__).resolve().parents[2]
DATA_DIR = REPO / "website" / "src" / "app" / "reference" / "_data"

# The repository's own package first, never an older installed copy.
if sys.path[:1] != [str(REPO)]:
    sys.path.insert(0, str(REPO))

#: Phrases public text never uses (house style for everything published).
_BANNED = [
    ("\u2014", "an em-dash"),
    ("not just", '"not just"'),
    ("not only", '"not only"'),
    ("more than just", '"more than just"'),
]


def style_problems(text: str) -> List[str]:
    """The house-style problems in one piece of public text."""
    found = []
    lower = text.lower()
    for needle, label in _BANNED:
        if needle in lower:
            found.append(label)
    # "Vouch" on its own means Vouch Protocol and is written in full. Names
    # in code (vouch.verify, @vouch-protocol-official, VouchCredential, the
    # vouch command) are fine.
    for match in re.finditer(r"(?<![\w./@`'-])Vouch(?![\w.-])", text):
        after = text[match.end() : match.end() + 9]
        if not after.startswith(" Protocol"):
            found.append('"Vouch" without "Protocol"')
            break
    return found


def check_style(texts: Iterable[str], where: str) -> None:
    """Stop the generator when public text breaks the house style."""
    problems = []
    for text in texts:
        for problem in style_problems(text):
            problems.append(f"{where}: {problem} in: {text[:120]!r}")
    if problems:
        raise SystemExit("\n".join(problems))


#: Fields that hold code, values or commands rather than prose.
CODE_FIELDS = frozenset(
    {
        "default",
        "defaults",
        "usage",
        "command",
        "example",
        "snippet",
        "value",
        "name",
        "flags",
        "choices",
        "curl",
        "signature",
        "request",
        "response",
        "schema",
        "path",
        "pointer",
        "key",
    }
)


def all_strings(value: Any) -> List[str]:
    """Every prose string inside a JSON value (code and values left out)."""
    out: List[str] = []
    if isinstance(value, str):
        out.append(value)
    elif isinstance(value, dict):
        for key, item in value.items():
            if key not in CODE_FIELDS:
                out.extend(all_strings(item))
    elif isinstance(value, list):
        for item in value:
            out.extend(all_strings(item))
    return out


def render_json(document: Any) -> str:
    """The exact text a data file holds: sorted nowhere, two-space indent."""
    return json.dumps(document, indent=2, ensure_ascii=False) + "\n"


def write_or_check(path: Path, text: str, check: bool) -> bool:
    """Write ``text`` to ``path``, or with ``check`` report whether it is current.

    Returns True when the file already held exactly this text.
    """
    current = path.read_text(encoding="utf-8") if path.exists() else None
    if current == text:
        return True
    if check:
        import difflib

        diff = difflib.unified_diff(
            (current or "").splitlines(),
            text.splitlines(),
            fromfile=f"{path.name} (committed)",
            tofile=f"{path.name} (generated)",
            lineterm="",
        )
        print("\n".join(list(diff)[:200]), file=sys.stderr)
        return False
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8", newline="\n") as handle:
        handle.write(text)
    return False


#: What the last release had: written by released.py, read by the generators.
RELEASED = REPO / "scripts" / "reference" / "released.json"


def _member_key(lang: str, type_name: str, signature: str) -> str:
    """How a wrapper member is matched across releases. Modifiers that do not
    change how it is called (final, synchronized) are left out, and so are
    Java parameter names, which a caller never writes."""
    sig = re.sub(r"\b(final|synchronized)\s+", "", signature)
    if lang == "jvm":
        sig = re.sub(r"\s+\w+(?=\s*[,)])", "", sig)
    return f"{lang}|{type_name}|{sig}"


def released_names(section: str, document: Any) -> Dict[str, Set[str]]:
    """The names one reference data file holds, keyed the way released.json
    stores them. ``section`` is cli, policy, refusals or sdks."""
    out: Dict[str, Set[str]] = {}
    if section == "cli":
        out["cli.commands"] = {c["path"] for c in document["commands"]}
        out["cli.options"] = {
            f"{c['path']}|{o['name']}" for c in document["commands"] for o in c["options"]
        } | {f"|{o['name']}" for o in document.get("globalOptions", [])}
    elif section == "policy":
        out["policy.keys"] = {k["pointer"] for k in document["keys"]}
    elif section == "refusals":
        out["refusals.reasons"] = {r["reason"] for g in document["groups"] for r in g["reasons"]}
        out["refusals.codes"] = {c["code"] for c in document.get("codes", [])}
    elif section == "sdks":
        out["sdks.types"] = {
            f"{lang['id']}|{t['name']}" for lang in document["languages"] for t in lang["types"]
        }
        out["sdks.members"] = {
            _member_key(lang["id"], t["name"], m["signature"])
            for lang in document["languages"]
            for t in lang["types"]
            for m in t["members"]
        }
    return out


def mark_new(section: str, document: Any) -> Any:
    """Set ``"newIn": <next release>`` on every entry the last release did not
    have, so the website can show "new in 4.5.0", and add ``"released"`` with
    both numbers for the page text. Reads only released.json."""
    if not RELEASED.exists():
        return document
    released = json.loads(RELEASED.read_text(encoding="utf-8"))
    names = {key: set(values) for key, values in released["names"].items()}
    new_in = released["next"]
    # The pages say which release the marks compare against.
    document["released"] = {
        "version": released["release"],
        "next": new_in,
        "packages": released.get("packages", {}),
    }

    def known(key: str, name: str) -> bool:
        return name in names.get(key, set())

    if section == "cli":
        for c in document["commands"]:
            if not known("cli.commands", c["path"]):
                c["newIn"] = new_in
                continue
            for o in c["options"]:
                if not known("cli.options", f"{c['path']}|{o['name']}"):
                    o["newIn"] = new_in
        for o in document.get("globalOptions", []):
            if not known("cli.options", f"|{o['name']}"):
                o["newIn"] = new_in
    elif section == "policy":
        for k in document["keys"]:
            if not known("policy.keys", k["pointer"]):
                k["newIn"] = new_in
    elif section == "refusals":
        for g in document["groups"]:
            for r in g["reasons"]:
                if not known("refusals.reasons", r["reason"]):
                    r["newIn"] = new_in
        for c in document["codes"]:
            if not known("refusals.codes", c["code"]):
                c["newIn"] = new_in
    elif section == "sdks":
        for lang in document["languages"]:
            for t in lang["types"]:
                if not known("sdks.types", f"{lang['id']}|{t['name']}"):
                    t["newIn"] = new_in
                    continue
                for m in t["members"]:
                    if not known(
                        "sdks.members", _member_key(lang["id"], t["name"], m["signature"])
                    ):
                        m["newIn"] = new_in
    return document


def main_for(build, out_name: str) -> int:
    """The command line every generator shares: ``[--check]``."""
    check = "--check" in sys.argv[1:]
    document = build()
    check_style(all_strings(document), out_name)
    path = DATA_DIR / out_name
    fresh = write_or_check(path, render_json(document), check)
    rel = os.path.relpath(path, REPO)
    if check and not fresh:
        print(f"{rel} is out of date: run python3 scripts/reference/build_all.py", file=sys.stderr)
        return 1
    print(f"{rel}: {'up to date' if fresh else 'written'}")
    return 0
