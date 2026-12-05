"""Build the Python and TypeScript API reference pages.

- Python: pdoc (dev-only dependency, pinned in pyproject.toml) renders the
  ``vouch`` package and every public module under it into
  ``website/public/reference/python/``. Private modules (a name part that
  starts with "_") are left out, and so is ``vouch.pro``.
- TypeScript: TypeDoc (dev-only dependency, pinned in
  packages/sdk-ts/package.json) renders the SDK's public entry point into
  ``website/public/reference/typescript/``.

Both folders are build output: they are not committed, and the website deploy
runs this script before ``npm run build``.

    python3 scripts/reference/gen_api_docs.py [--python] [--typescript] [--reuse DIR]
    python3 scripts/reference/gen_api_docs.py --print-pdoc | --print-typedoc
    python3 scripts/reference/gen_api_docs.py --print-inputs-python | --print-inputs-typescript

The output is deterministic: the same sources give the same bytes (pdoc runs
with ``PYTHONHASHSEED=0``, so a set's default value prints in one order, and
object addresses are taken out). Each folder gets an ``inputs-sha256.txt`` stamp,
a digest of everything the pages are made from. With ``--reuse DIR`` (the
deployed copy, ``docs/reference``), a folder whose stamp there matches is
copied instead of built again, so an unchanged API is never rebuilt and the
deploy finds nothing new to commit.

With neither flag it builds both. ``--print-pdoc`` and ``--print-typedoc``
print the pinned requirement, for CI to install. TypeDoc runs from
``$TYPEDOC`` when set, else from packages/sdk-ts/node_modules.
"""

from __future__ import annotations

import contextlib
import importlib
import io
import json
import os
import pkgutil
import re
import shutil
import subprocess
import sys
import warnings
from pathlib import Path
from typing import List, Tuple

from _common import REPO

PUBLIC = REPO / "website" / "public" / "reference"
SDK_TS = REPO / "packages" / "sdk-ts"
#: The stamp each output folder carries: the digest of its inputs.
STAMP = "inputs-sha256.txt"
#: An object address in a default value (``<object at 0x7f...>``).
_ADDRESS = re.compile(r" at 0x[0-9a-fA-F]+")
#: Modules documented on their own pages instead (the CLI reference).
SKIP = {"vouch.cli"}


def pinned(tool: str) -> str:
    """The pinned requirement for pdoc (pyproject.toml) or TypeDoc
    (packages/sdk-ts/package.json), so CI installs exactly that version."""
    if tool == "pdoc":
        m = re.search(r'"(pdoc==[^";]+)', (REPO / "pyproject.toml").read_text())
        return m.group(1) if m else "pdoc"
    package = json.loads((SDK_TS / "package.json").read_text())
    return "typedoc@" + package["devDependencies"]["typedoc"]


def _private(name: str) -> bool:
    parts = name.split(".")
    return any(p.startswith("_") for p in parts) or parts[:2] == ["vouch", "pro"]


def python_modules() -> Tuple[List[str], List[str]]:
    """(modules to document, modules skipped because they did not import)."""
    sys.path.insert(0, str(REPO))
    import vouch

    found, skipped = ["vouch"], []

    def failed(name: str) -> None:
        skipped.append(name)

    warnings.simplefilter("ignore")
    for info in pkgutil.walk_packages(vouch.__path__, "vouch.", onerror=failed):
        name = info.name
        if _private(name) or name in SKIP or any(name.startswith(s + ".") for s in SKIP):
            continue
        try:
            with (
                contextlib.redirect_stdout(io.StringIO()),
                contextlib.redirect_stderr(io.StringIO()),
            ):
                importlib.import_module(name)
        except BaseException:  # noqa: BLE001 - an optional dependency is missing
            skipped.append(name)
            continue
        found.append(name)
    return found, skipped


def _digest(paths: List[Path], extra: str) -> str:
    """SHA-256 over the relative path and bytes of every file under
    ``paths`` (sorted), plus ``extra`` (the tool version)."""
    import hashlib

    h = hashlib.sha256(extra.encode())
    files: List[Path] = []
    for root in paths:
        if root.is_file():
            files.append(root)
        elif root.is_dir():
            files.extend(f for f in root.rglob("*") if f.is_file() and "__pycache__" not in f.parts)
    for f in sorted(set(files)):
        h.update(str(f.relative_to(REPO)).replace(os.sep, "/").encode() + b"\0")
        h.update(f.read_bytes() + b"\0")
    return h.hexdigest()


def python_inputs() -> str:
    here = Path(__file__).resolve().parent
    sources = [
        p
        for p in (REPO / "vouch").rglob("*.py")
        if not _private(".".join(p.relative_to(REPO).with_suffix("").parts))
    ]
    return _digest(sources + [here / "pdoc-templates", Path(__file__)], pinned("pdoc"))


def typescript_inputs() -> str:
    return _digest(
        [SDK_TS / "src", SDK_TS / "typedoc.json", SDK_TS / "tsconfig.json", Path(__file__)],
        pinned("typedoc"),
    )


def _reused(lang: str, digest: str, reuse: "Path | None") -> bool:
    """Copy the deployed folder for ``lang`` when its stamp matches."""
    if reuse is None:
        return False
    deployed = reuse / lang
    stamp = deployed / STAMP
    if not stamp.is_file() or stamp.read_text().strip() != digest:
        return False
    out = PUBLIC / lang
    if out.exists():
        shutil.rmtree(out)
    shutil.copytree(deployed, out)
    print(f"{lang} API: unchanged, reused {deployed}")
    return True


def _scrub(folder: Path) -> None:
    """Take object addresses out of the rendered pages."""
    for page in folder.rglob("*.html"):
        text = page.read_text(encoding="utf-8")
        clean = _ADDRESS.sub("", text)
        if clean != text:
            page.write_text(clean, encoding="utf-8")


def build_python(reuse: "Path | None" = None) -> int:
    out = PUBLIC / "python"
    digest = python_inputs()
    if _reused("python", digest, reuse):
        return 0
    try:
        import pdoc
        import pdoc.render
    except ImportError:
        print('pdoc is not installed: pip install "pdoc==16.0.0"', file=sys.stderr)
        return 1
    modules, skipped = python_modules()
    if out.exists():
        shutil.rmtree(out)
    pdoc.render.configure(
        docformat="google",
        show_source=False,
        search=False,
        footer_text="Vouch Protocol Python API",
        template_directory=Path(__file__).resolve().parent / "pdoc-templates",
        favicon="/favicon.ico",
    )
    # pdoc walks every submodule of "vouch" itself, so a module whose optional
    # dependency is missing must be named as an exclusion or the build stops.
    pdoc.pdoc(*modules, *("!" + name for name in skipped), output_directory=out)
    _scrub(out)
    (out / STAMP).write_text(digest + "\n")
    print(f"Python API: {len(modules)} modules written to {out.relative_to(REPO)}")
    if skipped:
        print("  not imported (optional dependency missing): " + ", ".join(skipped))
    return 0


def build_typescript(reuse: "Path | None" = None) -> int:
    out = PUBLIC / "typescript"
    digest = typescript_inputs()
    if _reused("typescript", digest, reuse):
        return 0
    typedoc = Path(os.environ.get("TYPEDOC") or SDK_TS / "node_modules" / ".bin" / "typedoc")
    if not typedoc.exists():
        print("TypeDoc is not installed: run npm install in packages/sdk-ts", file=sys.stderr)
        return 1
    if out.exists():
        shutil.rmtree(out)
    # The options live in packages/sdk-ts/typedoc.json, so `npx typedoc` there
    # builds the same pages.
    cmd = [str(typedoc), "--options", "typedoc.json", "--out", str(out), "--logLevel", "Error"]
    result = subprocess.run(cmd, cwd=SDK_TS)
    if result.returncode != 0:
        return result.returncode
    (out / STAMP).write_text(digest + "\n")
    pages = sum(1 for _ in out.rglob("*.html"))
    print(f"TypeScript API: {pages} pages written to {out.relative_to(REPO)}")
    return 0


def main() -> int:
    args = sys.argv[1:]
    for tool in ("pdoc", "typedoc"):
        if f"--print-{tool}" in args:
            print(pinned(tool))
            return 0
    if "--print-inputs-python" in args:
        print(python_inputs())
        return 0
    if "--print-inputs-typescript" in args:
        print(typescript_inputs())
        return 0
    # A set's repr depends on string hashing: run with a fixed seed so the
    # same sources always give the same pages.
    if os.environ.get("PYTHONHASHSEED") != "0":
        env = dict(os.environ, PYTHONHASHSEED="0")
        return subprocess.call([sys.executable, str(Path(__file__).resolve()), *args], env=env)
    reuse = None
    if "--reuse" in args:
        i = args.index("--reuse")
        reuse = (REPO / args[i + 1]).resolve()
    both = not ("--python" in args or "--typescript" in args)
    status = 0
    if both or "--python" in args:
        status |= build_python(reuse)
    if both or "--typescript" in args:
        status |= build_typescript(reuse)
    return status


if __name__ == "__main__":
    os.environ.setdefault("PYTHONWARNINGS", "ignore")
    raise SystemExit(main())
