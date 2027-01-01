"""Check that every feature reaches every language.

``sdks/features.json`` lists what a developer can do with Vouch Protocol, and
the name to use in each of the eight languages. This script reads the public
names from the source code, and stops when the list and the code differ.

    python3 scripts/reference/check_features.py          check
    python3 scripts/reference/check_features.py --write  bring the list and the
                                                         made test files up to date

It needs only Python's standard library, and builds nothing.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
import textwrap
from fnmatch import fnmatchcase
from typing import Any, Dict, List, Optional, Set

from public_names import REPO, Names, public_names, source_files, uniffi_names

SHOWN = "sdks/features.json"
LIST = REPO / SHOWN

LANGUAGES = {
    "python": "Python",
    "typescript": "TypeScript",
    "go": "Go",
    "rust": "Rust",
    "cpp": "C++",
    "dotnet": ".NET",
    "java": "Java",
    "swift": "Swift",
}
#: The only words for what a language does not have yet. No dates.
MISSING = ("planned", "being built")


def key(name: str) -> str:
    """The same text for ``verify_proof``, ``verifyProof`` and ``VerifyProof(_:)``."""
    return re.sub(r"\(.*", "", name).replace("::", ".").replace("_", "").lower()


def _as_cell(cell: Any) -> Dict[str, Any]:
    """What a row says about one language. A name alone is short for {"name": ...}."""
    return cell if isinstance(cell, dict) else {} if cell is None else {"name": cell}


def _used_names(listed: Dict[str, Any], language: str) -> List[str]:
    """The names the rows give one language, the "today" ones included."""
    cells = [_as_cell(row.get("names", {}).get(language)) for row in listed["features"]]
    return sorted({c[k] for c in cells for k in ("name", "today") if isinstance(c.get(k), str)})


def _landed(cell: Any, names: Names) -> Optional[str]:
    """The name a missing entry waits for ("as"), once the code has it."""
    wanted = _as_cell(cell).get("as")
    return (
        min((n for n in names if n.partition("(")[0] == wanted), default=None) if wanted else None
    )


def _missing(listed: Dict[str, Any]) -> int:
    cells = [cell for row in listed["features"] for cell in row.get("names", {}).values()]
    return sum("missing" in _as_cell(cell) for cell in cells)


# ---------------------------------------------------------------------------
# Finding what is wrong. Each line says what to do about it.
# ---------------------------------------------------------------------------


def _reason_problem(reason: Any) -> Optional[str]:
    if not isinstance(reason, str) or len(reason.strip()) < 20:
        return "gives no real reason. Say why in one plain sentence"
    if "thin wrapper" in reason.lower():
        return 'gives "thin wrapper" as the reason. That is a choice, so write "missing" instead'
    return None


def _cell_problem(cell: Any, said: str, names: Names) -> Optional[str]:
    if cell is None:
        return (
            f"says nothing about {said}. Write the {said} name, or "
            '{"missing": "planned"}, or {"cannot": "the reason"}'
        )
    cell = _as_cell(cell)
    if len({"name", "missing", "cannot"} & set(cell)) != 1:
        return f'must give {said} one thing: a name, or "missing", or "cannot"'
    for name in [str(cell[k]) for k in ("name", "today") if k in cell]:
        if name not in names:
            return f'gives {said} the name "{name}", and the {said} code has no such public name'
    if "missing" in cell and cell["missing"] not in MISSING:
        return f'must say "planned" or "being built" for {said}, with no date'
    if "cannot" in cell and _reason_problem(cell["cannot"]):
        return f"for {said} {_reason_problem(cell['cannot'])}"
    if _landed(cell, names):
        return f'waits for "{cell["as"]}" in {said}, and it is there now. Run with --write'
    return None


def _row_problems(rows: List[Dict[str, Any]], found: Dict[str, Names]) -> List[str]:
    out = []
    ids = [row.get("id") for row in rows]
    for row in rows:
        if ids.count(row.get("id")) > 1:
            out.append(f'"{row.get("id")}" is the id of two features. Give each its own')
        if not str(row.get("what", "")).strip():
            out.append(f'"{row.get("id")}" has no "what". Say in plain words what a developer gets')
        names = row.get("names", {})
        for language in sorted(set(names) - set(LANGUAGES)):
            out.append(f'"{row.get("id")}" names "{language}", which is not one of the eight')
        for language, said in LANGUAGES.items():
            problem = _cell_problem(names.get(language), said, found[language])
            if problem:
                out.append(f'"{row.get("id")}" {problem}')
    return out


def _new_name_problems(listed: Dict[str, Any], found: Dict[str, Names]) -> List[str]:
    out = []
    rows = listed["features"]
    also = [name for row in rows for name in row.get("also", [])]
    plain = {key(name) for name in also if "*" not in name}
    # Each pattern with the plain text it starts with, which is quick to compare.
    patterns = [(name, re.split(r"[*?\[]", name)[0]) for name in also if "*" in name]
    seen: Set[str] = set()
    for language, names in found.items():
        said = LANGUAGES.get(language, "the C interface")
        used = set(_used_names(listed, language))
        used |= {_landed(row.get("names", {}).get(language), names) for row in rows}
        new = []
        for full, name in sorted(names.items()):
            forms = name if name.path else ()
            covering = [
                p
                for p, start in patterns
                if any(form.startswith(start) and fnmatchcase(form, p) for form in forms)
            ]
            seen |= {key(name.short), *covering}
            if name.short and full not in used and key(name.short) not in plain and not covering:
                new.append(full)
        if new:
            out.append(
                f"New in {said}, and in no row of {SHOWN}: {', '.join(new)}. If a feature there "
                'already covers a name, add the name to that row, under "names" or "also". If it '
                "is a new feature, add a row that says something for all eight languages"
            )
    for name in also:
        if "*" in name and key(name).strip(".*") in ("", "vouch"):
            out.append(f'"{name}" covers everything. Write a pattern for one family of names')
        elif (name if "*" in name else key(name)) not in seen:
            out.append(f'"{name}" is in an "also" list, and no language has it. Take it out')
    return out


def _c_problems(listed: Dict[str, Any], in_c: Set[str], in_uniffi: Set[str]) -> List[str]:
    """The C interface and UniFFI offer the same functions, or say why not."""
    out = []
    for group, extra, has, lacks in (
        ("onlyInC", in_c - in_uniffi, "c_api.rs", "vouch_core.udl"),
        ("onlyInUniffi", in_uniffi - in_c, "vouch_core.udl", "c_api.rs"),
    ):
        reasons = listed[group]
        for name in sorted(extra - set(reasons)):
            out.append(
                f'"{name}" is in {has} and not in {lacks}, so some languages would not get it. '
                f'Add it to {lacks} as well, or give the reason under "{group}" in {SHOWN}'
            )
        for name, reason in reasons.items():
            if name not in extra:
                out.append(f'"{name}" does not belong under "{group}" any more. Run with --write')
            elif _reason_problem(reason):
                out.append(f'"{name}" under "{group}" {_reason_problem(reason)}')
    return out


def _count_problems(listed: Dict[str, Any], on_main: Optional[int]) -> List[str]:
    """The number of missing entries only goes down."""
    now, allowed = _missing(listed), listed["mayBeMissing"]
    out = []
    if now > allowed:
        out.append(
            f'{now} entries say "missing", and "mayBeMissing" allows {allowed}. A new feature goes '
            "into every language, so build it where it is missing before this change goes in"
        )
    if now < allowed:
        out.append(f'"mayBeMissing" is {allowed}, and only {now} are missing. Run with --write')
    if on_main is not None and allowed > on_main:
        out.append(
            f'"mayBeMissing" went up from {on_main} to {allowed}, and it may only go down. Put '
            f"{on_main} back, and build the feature in the languages that do not have it"
        )
    return out


def problems(
    listed: Dict[str, Any],
    found: Dict[str, Names],
    in_uniffi: Set[str],
    on_main: Optional[int] = None,
) -> List[str]:
    """Every way the list and the code differ."""
    in_c = {name.short for name in found["c"].values()}
    return (
        _row_problems(listed["features"], found)
        + _new_name_problems(listed, found)
        + _c_problems(listed, in_c, in_uniffi)
        + _count_problems(listed, on_main)
    )


def missing_on_main() -> Optional[int]:
    """The number on the main branch, when git has a copy of that branch here."""
    shown = subprocess.run(
        ["git", "show", f"origin/main:{SHOWN}"], cwd=REPO, capture_output=True, text=True
    )
    return None if shown.returncode else json.loads(shown.stdout)["mayBeMissing"]


# ---------------------------------------------------------------------------
# Writing the list, and the tests that only have to compile
# ---------------------------------------------------------------------------


def tidy(listed: Dict[str, Any], found: Dict[str, Names], in_uniffi: Set[str]) -> None:
    """Fill in the names that are there now, and lower the number. It never raises it."""
    for row in listed["features"]:
        for language in set(row["names"]) & set(LANGUAGES):
            cell, names = _as_cell(row["names"][language]), found[language]
            landed = _landed(cell, names)
            if landed:
                row["names"][language] = landed
                # The name to use until now is still there, and still needs its place.
                before = (
                    names[cell["today"]].short.partition("(")[0]
                    if cell.get("today") in names
                    else ""
                )
                if before and before not in row.setdefault("also", []):
                    row["also"].append(before)
    in_c = {name.short for name in found["c"].values()}
    for group, extra in (("onlyInC", in_c - in_uniffi), ("onlyInUniffi", in_uniffi - in_c)):
        listed[group] = {name: why for name, why in listed[group].items() if name in extra}
    listed["mayBeMissing"] = min(listed["mayBeMissing"], _missing(listed))


def render(listed: Dict[str, Any]) -> str:
    """The list as text: one line for each language, and "also" filled to the margin."""

    def text(value: Any) -> str:
        return json.dumps(value, ensure_ascii=False)

    rows = []
    for row in listed["features"]:
        names = ",\n".join(f"        {text(k)}: {text(v)}" for k, v in row["names"].items())
        parts = [f'      "id": {text(row["id"])}', f'      "what": {text(row["what"])}']
        parts.append(f'      "names": {{\n{names}\n      }}')
        if row.get("also"):
            words = ", ".join(map(text, row["also"]))
            filled = textwrap.wrap(words, 90, break_long_words=False, break_on_hyphens=False)
            parts.append('      "also": [\n        ' + "\n        ".join(filled) + "\n      ]")
        rows.append("    {\n" + ",\n".join(parts) + "\n    }")
    top = {name: value for name, value in listed.items() if name != "features"}
    start = json.dumps(top, ensure_ascii=False, indent=2)[: -len("\n}")]
    return start + ',\n  "features": [\n' + ",\n".join(rows) + "\n  ]\n}\n"


def _on_any_type(folder: str, ending: str) -> Set[str]:
    """The methods under a folder that work on any type. One cannot be named
    without saying which type, so the made test names the type it is on instead."""
    generic = re.compile(r"\b(?:fn|func) (\w+)(?=\s*(?:<|\([^{;]*\b(?:impl|some)\b))")
    return {name for _, text in source_files(folder, ending) for name in generic.findall(text)}


def _method(name: str) -> str:
    return re.findall(r"\w+", name.partition("(")[0])[-1]


def sorted_uses(uses: Dict[str, str]) -> List[str]:
    """The ``use`` lines in rustfmt's order, so the made file stays as formatted."""

    def order(path: str) -> list:
        return [(not part[:1].islower(), part) for part in path.split("::")]

    return [uses[path] for path in sorted(uses, key=order)]


def made_tests(listed: Dict[str, Any], found: Dict[str, Names]) -> Dict[str, str]:
    """Rust, C++ and Swift cannot look a name up while running, so these files
    compile only when every name in the list exists."""
    note = f"Made from {SHOWN} by scripts/reference/check_features.py --write."
    rust = [f"//! {note}", "//! It compiles only when every name exists.", ""]
    rust += ['#![cfg(feature = "std")]', "#![allow(unused_imports)]", ""]
    methods = []
    on_any_type = _on_any_type("core/vouch-core/src", ".rs")
    uses = {}  # path -> its lines, written in the order rustfmt keeps them
    for name in _used_names(listed, "rust"):
        only = '#[cfg(feature = "sdk")]\n' if name.startswith("sdk::") else ""
        is_method = name.split("::")[-2][0].isupper()
        if is_method and _method(name) in on_any_type:
            path = name.rpartition("::")[0]
            uses[path + " " + name] = f"{only}use vouch_core::{path} as _;"
        elif is_method:
            methods.append(f"{'    ' + only if only else ''}    let _ = vouch_core::{name};")
        else:
            uses[name + " " + name] = f"{only}use vouch_core::{name} as _;"
    # rustfmt puts a snake_case name before a CamelCase one.
    rust += sorted_uses(uses)
    rust += ["", "#[test]", "fn every_name_in_the_feature_list_exists() {", *methods, "}", ""]

    cpp = [f"// {note}", "// It compiles only when every name exists.", ""]
    cpp += [f'#include "{path.name}"' for path, _ in source_files("sdks/cpp/include", ".hpp")]
    cpp.append("")
    for i, name in enumerate(_used_names(listed, "cpp")):
        owner = name.rpartition("::")[0]
        opened = f"struct Name{i} : {owner}" if owner in found["cpp"] else f"namespace name{i}"
        cpp.append(f"{opened} {{ using {name}; }}" + ";" * opened.startswith("struct"))
    cpp += ["", "int main() { return 0; }", ""]

    swift = [f"// {note}", "// It compiles only when every name exists.", ""]
    swift += ["import XCTest", "", "import VouchCore", ""]
    swift += ["final class FeatureNamesTests: XCTestCase {"]
    swift += ["    func testEveryNameInTheFeatureListExists() {"]
    on_any_type = _on_any_type("sdks/swift/Sources/VouchCore", ".swift")
    for name in _used_names(listed, "swift"):
        if _method(name) in on_any_type:
            name = name.partition("(")[0].rpartition(".")[0]
        # A method that takes nothing is named without "()", which would call it.
        named = name[:-2] if name.endswith("()") else name + ".self" * ("(" not in name)
        swift.append(f"        _ = {named}")
    swift += ["    }", "}", ""]
    return {
        "core/vouch-core/tests/feature_names.rs": "\n".join(rust),
        "sdks/cpp/test/test_feature_names.cpp": "\n".join(cpp),
        "sdks/swift/Tests/VouchCoreTests/FeatureNamesTests.swift": "\n".join(swift),
    }


def main(arguments: List[str]) -> int:
    listed = json.loads(LIST.read_text(encoding="utf-8"))
    found, in_uniffi = public_names(), uniffi_names()
    if "--write" in arguments:
        tidy(listed, found, in_uniffi)
        LIST.write_text(render(listed), encoding="utf-8")
        for name, text in made_tests(listed, found).items():
            (REPO / name).write_text(text, encoding="utf-8")
    on_main = missing_on_main()
    if on_main is None:
        print(f'There is no copy of {SHOWN} from main here, so "mayBeMissing" was not compared.')
    wrong = problems(listed, found, in_uniffi, on_main)
    for name, text in made_tests(listed, found).items():
        path = REPO / name
        if not path.is_file() or path.read_text(encoding="utf-8") != text:
            wrong.append(f"{name} is not up to date. Run with --write")
    if wrong:
        print(f"{SHOWN} and the code do not agree:\n")
        print("\n".join(f"- {line}." for line in wrong))
        print("\n--write is: python3 scripts/reference/check_features.py --write")
        return 1
    print(f"{len(listed['features'])} features, {_missing(listed)} entries still missing.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
