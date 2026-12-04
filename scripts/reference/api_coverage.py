"""Which public Python and TypeScript functions lack a description or an example.

Python: every name in ``vouch.__all__`` needs a docstring with an
``Example:`` section holding a fenced python block (the test suite runs it),
and every public method and property of those classes needs a docstring.

TypeScript: every function and class the SDK's entry point exports needs a
doc comment, and an ``@example`` with a fenced block (the SDK's
doc-examples test runs it). The exports listed in ``api-gaps-baseline.json``
are the ones that had no description or example when this check began; that
list may only shrink.

    python3 scripts/reference/api_coverage.py

prints the gaps and exits 1 when there is one outside the baseline.
"""

from __future__ import annotations

import dataclasses
import inspect
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Dict, List, Optional

from _common import REPO

BASELINE = REPO / "scripts" / "reference" / "api-gaps-baseline.json"
SDK_TS = REPO / "packages" / "sdk-ts"

FENCED_PYTHON = re.compile(r"^\s*Examples?:\s*\n\s*```python\n(.*?)\n\s*```", re.S | re.M)


def python_examples(doc: str) -> List[str]:
    """The fenced python blocks under Example: in a docstring, dedented."""
    out = []
    for m in FENCED_PYTHON.finditer(doc or ""):
        lines = m.group(1).split("\n")
        indent = min((len(ln) - len(ln.lstrip()) for ln in lines if ln.strip()), default=0)
        out.append("\n".join(ln[indent:] for ln in lines) + "\n")
    return out


def python_gaps() -> Dict[str, List[str]]:
    sys.path.insert(0, str(REPO))
    import vouch

    no_description: List[str] = []
    no_example: List[str] = []
    for name in vouch.__all__:
        obj = getattr(vouch, name, None)
        if not (inspect.isclass(obj) or inspect.isfunction(obj)):
            continue
        doc = inspect.getdoc(obj) or ""
        if not doc.strip():
            no_description.append(name)
        if not python_examples(inspect.getdoc(obj) or ""):
            no_example.append(name)
        if inspect.isclass(obj):
            fields = (
                {f.name for f in dataclasses.fields(obj)}
                if dataclasses.is_dataclass(obj)
                else set()
            )
            for attr, value in vars(obj).items():
                if attr.startswith("_") or attr in fields:
                    continue
                func = (
                    value.fget if isinstance(value, property) else getattr(value, "__func__", value)
                )
                if inspect.isfunction(func) and not inspect.getdoc(func):
                    no_description.append(f"{name}.{attr}")
    return {"noDescription": no_description, "noExample": no_example}


def typedoc_json(typedoc: Optional[str] = None) -> Optional[dict]:
    """TypeDoc's JSON model of the SDK, or None when TypeDoc is not installed."""
    binary = Path(
        typedoc or os.environ.get("TYPEDOC") or SDK_TS / "node_modules" / ".bin" / "typedoc"
    )
    if not binary.exists():
        return None
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "api.json"
        subprocess.run(
            [str(binary), "--options", "typedoc.json", "--json", str(out), "--logLevel", "Error"],
            cwd=SDK_TS,
            check=True,
        )
        return json.loads(out.read_text())


def _has_text(comment: Optional[dict]) -> bool:
    return bool(comment and any(p.get("text", "").strip() for p in comment.get("summary", [])))


def _has_example(comment: Optional[dict]) -> bool:
    if not comment:
        return False
    for tag in comment.get("blockTags", []):
        if tag.get("tag") == "@example" and "```" in "".join(
            p.get("text", "") for p in tag.get("content", [])
        ):
            return True
    return False


def typescript_gaps(model: dict) -> Dict[str, List[str]]:
    no_description: List[str] = []
    no_example: List[str] = []
    for child in model.get("children", []):
        if child["kind"] not in (64, 128):  # functions and classes
            continue
        comments = [child.get("comment")] + [s.get("comment") for s in child.get("signatures", [])]
        if not any(_has_text(c) for c in comments):
            no_description.append(child["name"])
        if not any(_has_example(c) for c in comments):
            no_example.append(child["name"])
    return {"noDescription": sorted(no_description), "noExample": sorted(no_example)}


def problems(python: Dict[str, List[str]], typescript: Optional[Dict[str, List[str]]]) -> List[str]:
    """Gaps outside the baseline, and baseline entries that are now filled."""
    baseline = json.loads(BASELINE.read_text())
    out = [f"Python: {name} has no docstring" for name in python["noDescription"]]
    out += [f"Python: {name} has no runnable Example: section" for name in python["noExample"]]
    if typescript is not None:
        for kind, what in (("noDescription", "doc comment"), ("noExample", "@example")):
            allowed = set(baseline["typescript"][kind])
            now = set(typescript[kind])
            out += [f"TypeScript: {name} has no {what}" for name in sorted(now - allowed)]
            out += [
                f"TypeScript: {name} now has a {what}: remove it from {BASELINE.name}"
                for name in sorted(allowed - now)
            ]
    return out


def main() -> int:
    python = python_gaps()
    model = typedoc_json()
    typescript = typescript_gaps(model) if model is not None else None
    if typescript is None:
        print("TypeDoc not installed: TypeScript not checked", file=sys.stderr)
    found = problems(python, typescript)
    for line in found:
        print(line)
    if typescript is not None:
        print(
            f"TypeScript: {len(typescript['noDescription'])} exports without a doc comment and "
            f"{len(typescript['noExample'])} without an @example are in the baseline"
        )
    return 1 if found else 0


if __name__ == "__main__":
    raise SystemExit(main())
