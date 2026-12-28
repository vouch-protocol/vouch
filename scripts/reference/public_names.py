"""Read the public names of every language from the source code.

``check_features.py`` compares them with ``sdks/features.json``.

A public name is something a developer can call from their own code: a
function, a method, or a type that has methods. A constant, an error type or a
plain set of fields is not a feature by itself, so it needs no place in the
list. The programs (the ``vouch`` command, the servers and the sidecar) are
not read: one program serves every language.
"""

from __future__ import annotations

import ast
import re
import subprocess
from pathlib import Path
from typing import Dict, List, NamedTuple, Optional, Set, Tuple

REPO = Path(__file__).resolve().parents[2]

#: A name with one of these words in it is always listed by itself. A pattern
#: such as "robotics::*" never covers it.
ALWAYS_LISTED = re.compile(r"guard|policy|rules|replay", re.I)
ERROR_TYPE = re.compile(r"(Error|Exception)\b")


class Name(NamedTuple):
    short: str  # how "also" writes it. Empty: it exists, but needs no place in the list
    path: str  # what a pattern is matched against. Empty: no pattern covers it


Names = Dict[str, Name]


def source_files(folder: str, ending: str, skip: str = "$^") -> List[Tuple[Path, str]]:
    """The source files under a folder with their text, never one that git ignores."""
    out = subprocess.run(
        ["git", "ls-files", "--cached", "--others", "--exclude-standard", "--", folder],
        cwd=REPO,
        capture_output=True,
        text=True,
        check=True,
    )
    paths = [REPO / p for p in sorted(set(out.stdout.splitlines())) if p.endswith(ending)]
    keep = [p for p in paths if p.is_file() and not re.search(skip, p.relative_to(REPO).as_posix())]
    return [(p, p.read_text(encoding="utf-8")) for p in keep]


def _add_other_name(names: Names, new: str, old: str) -> None:
    """``new`` is another name for the type ``old``, or a type built on it."""
    for full in [n for n in names if n == old or re.match(re.escape(old) + r"\W", n)]:
        renamed = new + full[len(old) :]
        names.setdefault(renamed, Name(names[full].short, names[full].path))


def python_names() -> Names:
    """What ``import vouch`` gives goes by its short name, and so do the guard, the
    policy and the replay stores. The rest goes by its full path."""
    names: Names = {}
    trees = {}
    programs = r"^vouch/(cli|tools)/|^vouch/servers/(?!sidecar/client)"
    for path, text in source_files("vouch", ".py", skip=programs):
        module = path.relative_to(REPO).with_suffix("").as_posix().replace("/", ".")
        trees[re.sub(r"\.__init__$", "", module)] = ast.parse(text)
    front: Dict[str, str] = {}
    for node in trees["vouch"].body:
        if isinstance(node, ast.Assign) and getattr(node.targets[0], "id", "") == "_LAZY":
            front = ast.literal_eval(node.value)
    functions = (ast.FunctionDef, ast.AsyncFunctionDef)
    for module, tree in trees.items():
        package, _, last = module.rpartition(".")
        given: Optional[Set[str]] = None
        if last.startswith("_"):
            # A private file. Its package may still give some names away.
            given = {
                alias.name
                for node in ast.walk(trees.get(package, ast.Module([], [])))
                if isinstance(node, ast.ImportFrom)
                for alias in node.names
            }
            module = package
        if re.search(r"(^|\.)_", module):
            continue
        for node in tree.body:
            if isinstance(node, (ast.Assign, ast.AnnAssign)):
                target = node.target if isinstance(node, ast.AnnAssign) else node.targets[0]
                new, old = getattr(target, "id", "_"), getattr(node.value, "id", "")
                if new.isupper() and not new.startswith("_") and (given is None or new in given):
                    names[f"{module}.{new}"] = Name("", "")
                elif old and not new.startswith("_"):
                    _add_other_name(names, f"{module}.{new}", f"{module}.{old}")
            if not isinstance(node, functions + (ast.ClassDef,)) or node.name.startswith("_"):
                continue
            if given is not None and node.name not in given:
                continue
            found, values = [node.name], set()
            if isinstance(node, ast.ClassDef):
                found += [
                    f"{node.name}.{item.name}"
                    for item in node.body
                    if isinstance(item, functions) and not item.name.startswith("_")
                ]
                values = {
                    f"{node.name}.{item.name}"
                    for item in node.body
                    if isinstance(item, functions)
                    and re.search(r"property|setter", "".join(map(ast.dump, item.decorator_list)))
                }
            for name in found:
                full = f"{module}.{name}"
                is_front = front.get(node.name) == module or bool(
                    re.match(r"vouch\.(guard|policy|replay)\b", module)
                )
                names[full] = Name(name, "") if is_front else Name(full, full)
                if name in values:  # read, not called
                    names[full] = Name("", "")
    return names


def typescript_names() -> Names:
    """What the SDK exports, and what the MCP guard package exports ("mcp-guard:...")."""
    names: Names = {}
    for package, prefix in (("packages/sdk-ts", ""), ("packages/vouch-mcp-ts", "mcp-guard:")):
        sources = {
            re.sub(r"(/index)?\.ts$", "", p.relative_to(REPO / package / "src").as_posix()): text
            for p, text in source_files(package + "/src", ".ts", skip=r"\.test\.ts$")
        }
        classes: Dict[str, List[str]] = {}
        for text in sources.values():
            for name, body in re.findall(
                r"^export class (\w+)[^\n]*\{\n(.*?)^\}", text, re.M | re.S
            ):
                indent = min(len(s) for s in re.findall(r"^ +(?=\S)", body, re.M))
                method = rf"^ {{{indent}}}(?:static |async )*([a-z]\w*)(?:<[^>(]*>)?\("
                classes[name] = [m for m in re.findall(method, body, re.M) if m != "constructor"]
        for text in sources.values():
            for new, old in re.findall(r"^export const (\w+) = (\w+);", text, re.M):
                if old in classes:
                    classes[new] = classes[old]
        entry = re.sub(
            r"/\*.*?\*/|//[^\n]*",
            "",
            sources[""] if "" in sources else sources["index"],
            flags=re.S,
        )
        own = r"^export (?:async )?(?:function|class|const) (\w+)"
        found = [(name, name, "") for name in re.findall(own, entry, re.M)]
        for where in re.findall(r"export \* from '\./([^']+)'", entry):
            found += [(name, name, where) for name in re.findall(own, sources[where], re.M)]
        for items, where in re.findall(r"export \{([^}]*)\}(?: from '\./([^']+)')?", entry):
            for item in filter(None, (part.strip() for part in items.split(","))):
                old, _, new = item.partition(" as ")
                if not old.startswith("type "):
                    found.append((old, new or old, where))
        for old, new, where in found:
            for name in [new] + [f"{new}.{m}" for m in classes.get(old, [])]:
                path = f"{where}/{name}" if where.startswith("robotics") else ""
                names[prefix + name] = Name("" if name.isupper() else prefix + name, path)
    return names


def go_names() -> Names:
    names: Names = {}
    for path, text in source_files(
        "go-sidecar", ".go", skip=r"_test\.go$|/(internal|cmd|examples)/"
    ):
        package = path.parent.name
        for block in re.findall(r"^(?:const|var) \((.*?)^\)", text, re.M | re.S):
            for name in re.findall(r"^\t([A-Z]\w*)\b", block, re.M):
                names[f"{package}.{name}"] = Name("", "")
        for name in re.findall(r"^type ([A-Z]\w*)", text, re.M):
            names.setdefault(f"{package}.{name}", Name("", ""))
        for kind, name in re.findall(r"^func (?:\(\w* ?\*?(\w+)\) )?([A-Z]\w*)", text, re.M):
            if kind and not kind[0].isupper():
                continue
            for own in (kind, f"{kind}.{name}") if kind else (name,):
                full = f"{package}.{own}"
                is_front = package in ("signer", "policy")
                names[full] = Name(own, "") if is_front else Name(full, full)
    return names


def rust_names() -> Names:
    names: Names = {}
    crate = "core/vouch-core/src"
    public = re.findall(
        r"^pub mod (\w+);", (REPO / crate / "lib.rs").read_text(encoding="utf-8"), re.M
    )
    for path, text in source_files(crate, ".rs"):
        module = path.relative_to(REPO / crate).with_suffix("").parts[0]
        if module not in public:
            continue
        text = re.sub(r"^#\[cfg\(test\)\]\nmod \w+ \{\n.*?^\}", "", text, flags=re.M | re.S)
        for name in re.findall(r"^pub (?:struct|enum|trait) (\w+)", text, re.M):
            names.setdefault(f"{module}::{name}", Name("", ""))
        found = re.findall(r"^pub (?:const |unsafe )*fn (\w+)", text, re.M)
        for kind, body in re.findall(
            r"^impl(?:<[^>]*>)? (\w+)[^\n]*\{\n(.*?)^\}", text, re.M | re.S
        ):
            methods = re.findall(r"^    pub (?:const |unsafe )*fn (\w+)", body, re.M)
            found += [kind] * bool(methods) + [f"{kind}::{m}" for m in methods]
        for own in found:
            full = f"{module}::{own}"
            is_front = module in ("sdk", "guard", "policy", "rules")
            names[full] = Name(own, "") if is_front else Name(full, full)
    return names


def cpp_names() -> Names:
    names: Names = {}
    same: List[Tuple[str, str]] = []
    for _, text in source_files("sdks/cpp/include", ".hpp"):
        space: List[str] = []
        kind, public = "", False
        for line in (
            re.sub(r"\[\[\w+\]\] ", "", text).replace("decltype(auto)", "auto").splitlines()
        ):
            opened = re.match(r"namespace (\w+) \{", line)
            started = re.match(r"(class|struct) (\w+)\b[^;]*$", line)
            other = re.match(r"using (\w+) = (\w+);", line)
            if opened:
                space.append(opened.group(1))
            elif re.match(r"\}\s*// namespace", line):
                space.pop()
            elif started:
                kind, public = started.group(2) + "::", started.group(1) == "struct"
                if "detail" not in str(space):
                    names.setdefault("::".join(space + [started.group(2)]), Name("", ""))
            elif line.startswith("};"):
                kind = ""
            elif re.match(r" ?(public|private|protected):", line):
                public = "public" in line
            elif other:
                same.append(
                    ("::".join(space + [other.group(1)]), "::".join(space + [other.group(2)]))
                )
            if not space or "detail" in str(space) or (kind and not public):
                continue
            called = re.match(
                r"(  )?(?![ })#/]|return|explicit|using)[\w:<>,&* ]*?[ &*](\w+)\(",
                line,
            )
            if not called or bool(called.group(1)) != bool(kind):
                continue
            for own in (kind[:-2], kind + called.group(2)) if kind else (called.group(2),):
                full = "::".join(space + [own])
                names[full] = Name(full.partition("::")[2].replace("::", "."), full)
    for new, old in same:
        _add_other_name(names, new, old)
    return names


def _wrapper_names(folder: str, ending: str) -> Names:
    """.NET, Java and Swift: public types and their public methods, nested ones too."""
    names: Names = {}
    same: List[Tuple[str, str]] = []
    a_type = re.compile(
        r"( *)public (?:\w+ )*?(?:class|record|struct|enum|interface|protocol|extension|typealias)"
        r" (\w+)(?:.*?(?:: |extends |= )(\w+))?"
    )
    a_method = re.compile(
        r"( +)public (?!.*\boverride\b)[^=(]*?(?:\([^()]*\)\s*)?(\w+)(?:<[^>(]*>)?\("
    )
    for _, text in source_files(folder, ending, skip=r"/vouch_core\.swift$"):
        inside: List[Tuple[int, str]] = []
        lines = text.splitlines()
        for i, line in enumerate(lines):
            kind, method = a_type.match(line), a_method.match(line)
            if not kind and not method:
                continue
            indent = len((kind or method).group(1))
            inside = [(at, name) for at, name in inside if at < indent]
            if kind:
                inside.append((indent, kind.group(2)))
                names.setdefault(".".join(name for _, name in inside), Name("", ""))
                if kind.group(3):
                    same.append((kind.group(2), kind.group(3)))
                continue
            owner = ".".join(name for _, name in inside)
            called = method.group(2)
            if called in ("toString", "equals", "hashCode", "compareTo"):
                continue
            if not inside or called in (inside[-1][1], "init"):
                called = ""  # making one is what the type itself stands for
            elif ending == ".swift" and not re.search(r"\b(func|init)\b", method.group(0)):
                continue  # a value worked out when it is read, not a method
            elif ending == ".swift":
                called += _swift_labels(" ".join(lines[i : i + 20]).split(f"func {called}", 1)[1])
            for own in filter(None, (owner, called and f"{owner}.{called}")):
                short = re.sub(r"^(Vouch|VouchFleet|VouchCredentials(?=\.Cred))\.", "", own)
                names[own] = Name(short, own)
    for new, old in same:
        _add_other_name(names, new, old)
    return names


def _swift_labels(text: str) -> str:
    """``(_ a: Int, at b: [Int])`` as Swift writes a method's name: ``(_:at:)``."""
    text = text[text.index("(") :]
    depth, labels, start = 0, "", 0
    for at, letter in enumerate(text):
        depth += {"(": 1, "[": 1, "<": 1, ")": -1, "]": -1}.get(letter, 0)
        depth -= letter == ">" and text[at - 1] != "-"
        if (depth == 1 and letter == ",") or depth == 0:
            word = re.match(r"[(,\s]*(\w+)", text[start:at])
            labels += word.group(1) + ":" if word else ""
            start = at
        if depth == 0:
            return f"({labels})"
    raise ValueError(f"cannot read this Swift method: {text[:80]}")


def swift_names() -> Names:
    names = _wrapper_names("sdks/swift/Sources/VouchCore", ".swift")
    # Functions on their own, outside any type.
    for path, text in source_files("sdks/swift/Sources/VouchCore", ".swift"):
        if path.name == "vouch_core.swift":
            continue
        for found in re.finditer(r"^public func ([a-z]\w*)(?=\()", text, re.M):
            name = found.group(1)
            names[name + _swift_labels(text[found.start() :])] = Name(name, "")
    # What UniFFI makes can be called too. The C interface answers for those.
    text = (REPO / "sdks/swift/Sources/VouchCore/vouch_core.swift").read_text(encoding="utf-8")
    for name, rest in re.findall(r"^public func ([a-z]\w*)(\(.*)", text, re.M):
        names[name + _swift_labels(rest)] = Name("", "")
    return names


def c_names() -> Names:
    text = (REPO / "core/uniffi/src/c_api.rs").read_text(encoding="utf-8")
    found = re.findall(r'^pub extern "C" fn vouch_(\w+)\(', text, re.M)
    return {f"vouch_{n}": Name(n, f"vouch_{n}" if "robotics" in n else "") for n in found}


def uniffi_names() -> Set[str]:
    text = (REPO / "core/uniffi/src/vouch_core.udl").read_text(encoding="utf-8")
    text = re.sub(r"//[^\n]*", "", text)
    body = re.search(r"namespace vouch_core \{(.*?)^\};", text, re.M | re.S)
    return set(re.findall(r"(\w+)\(", body.group(1))) if body else set()


READERS = {
    "python": python_names,
    "typescript": typescript_names,
    "go": go_names,
    "rust": rust_names,
    "cpp": cpp_names,
    "dotnet": lambda: _wrapper_names("sdks/dotnet/VouchCore", ".cs"),
    "java": lambda: _wrapper_names("sdks/jvm/src/main/java", ".java"),
    "swift": swift_names,
    "c": c_names,
}


def read(language: str) -> Names:
    names = READERS[language]()
    for full, name in names.items():
        if ERROR_TYPE.search(full):
            names[full] = Name("", "")
        elif ALWAYS_LISTED.search(full.partition("(")[0]):
            names[full] = Name(name.short, "")
    return names


def public_names() -> Dict[str, Names]:
    """Every public name, by language, and under "c" the C interface."""
    return {language: read(language) for language in READERS}
