"""Generate the compact .NET, JVM and Swift reference.

Their own documentation tools (DocFX, Javadoc, DocC) need toolchains this
build does not carry, so this script reads the public wrapper source instead:
every public type and member, its signature, and the doc comment above it.
The generated bindings underneath (UniFFI's vouch_core.swift and
vouch_core.kt) are left out: the wrappers are the API to call. Writes
``website/src/app/reference/_data/sdks.json``.

    python3 scripts/reference/gen_sdks.py [--check]
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from _common import REPO, main_for, mark_new

SDKS = REPO / "sdks"


def _version(path: Path, pattern: str) -> str:
    m = re.search(pattern, path.read_text()) if path.exists() else None
    return m.group(1) if m else ""


def _clean_doc(lines: List[str]) -> str:
    """Doc comment text without comment markers, XML tags or code fences."""
    text = "\n".join(lines)
    text = re.sub(r"```.*?```", "", text, flags=re.S)
    text = re.sub(r"<pre>.*?</pre>", "", text, flags=re.S)
    text = re.sub(r'<see cref="([^"]+)"\s*/>', r"`\1`", text)
    text = re.sub(r"<paramref name=\"([^\"]+)\"\s*/>", r"\1", text)
    text = re.sub(r"</?(summary|remarks|para|c|code)>", "", text)
    text = re.sub(r"<(param|returns|exception)[^>]*>.*?</\1>", "", text, flags=re.S)
    text = re.sub(r"\{@(?:link|code) ([^}]+)\}", r"`\1`", text)
    text = re.sub(r"``([^`]+)``", r"`\1`", text)
    # Javadoc block tags (@param, @return) come last, and may run over lines.
    text = re.sub(r"^\s*@\w+.*\Z", "", text, flags=re.M | re.S)
    paragraphs = [" ".join(p.split()) for p in re.split(r"\n\s*\n", text)]
    return "\n\n".join(p for p in paragraphs if p)


def _signature(lines: List[str], start: int, stop_chars: str) -> Tuple[str, int]:
    """The declaration starting at ``start``, up to its body, "=>" or end."""
    parts: List[str] = []
    depth = 0
    i = start
    while i < len(lines):
        line = lines[i]
        j = 0
        while j < len(line):
            ch = line[j]
            if depth <= 0 and line.startswith("=>", j):
                parts.append(line[:j])
                return " ".join(" ".join(parts).split()), i
            if ch in "(<[":
                depth += 1
            elif ch in ")>]":
                depth -= 1
            elif depth <= 0 and ch in stop_chars:
                parts.append(line[:j])
                return " ".join(" ".join(parts).split()).rstrip(" ="), i
            j += 1
        parts.append(line)
        i += 1
    return " ".join(" ".join(parts).split()), i


def _scan(
    path: Path,
    doc_prefix: str,
    member_re: re.Pattern,
    type_re: re.Pattern,
    stop_chars: str,
    javadoc: bool = False,
) -> List[Dict[str, Any]]:
    """Public types and their public members, with doc comments."""
    lines = path.read_text().splitlines()
    types: List[Dict[str, Any]] = []
    current: Optional[Dict[str, Any]] = None
    doc: List[str] = []
    in_javadoc = False
    i = 0
    while i < len(lines):
        raw = lines[i]
        line = raw.strip()
        if javadoc:
            if line.startswith("/**"):
                in_javadoc = True
                doc = []
                line = line[3:]
            if in_javadoc:
                end = "*/" in line
                text = line.split("*/")[0].lstrip("*").strip()
                if text:
                    doc.append(text)
                elif doc:
                    doc.append("")
                in_javadoc = not end
                i += 1
                continue
        elif line.startswith(doc_prefix):
            doc.append(line[len(doc_prefix) :].strip())
            i += 1
            continue
        if line.startswith("@") or line.startswith("["):
            i += 1  # attributes and annotations
            continue
        tm = type_re.match(raw)
        if tm:
            current = {
                "name": tm.group("name"),
                "kind": tm.group("kind"),
                "summary": _clean_doc(doc),
                "members": [],
            }
            types.append(current)
            doc = []
            i += 1
            continue
        mm = member_re.match(raw)
        if mm and current is not None:
            if (
                re.match(r"^\s*public (?:static |private\(set\) )*(?:let|var) ", raw)
                and "{" not in raw
            ):
                # A Swift stored property: one line.
                signature, end = raw.strip(), i
            else:
                signature, end = _signature(lines, i, stop_chars)
            signature = re.sub(r"\s+\)", ")", re.sub(r"\(\s+", "(", signature)).rstrip(",")
            current["members"].append({"signature": signature, "summary": _clean_doc(doc)})
            doc = []
            i = end + 1
            continue
        if line and not line.startswith("//"):
            doc = []
        i += 1
    return [t for t in types if t["members"] or t["summary"]]


def dotnet() -> Dict[str, Any]:
    folder = SDKS / "dotnet" / "VouchCore"
    type_re = re.compile(
        r"^public (?:static |sealed |abstract |partial )*(?P<kind>class|record|struct|enum|interface) (?P<name>\w+)"
    )
    member_re = re.compile(
        r"^    public (?!(?:static |sealed )*(?:class|record|struct|enum|interface) )"
    )
    types: List[Dict[str, Any]] = []
    for path in sorted(folder.glob("*.cs")):
        for t in _scan(path, "///", member_re, type_re, "{;"):
            t["file"] = str(path.relative_to(REPO))
            types.append(t)
    return {
        "id": "dotnet",
        "name": ".NET",
        "package": "VouchProtocol.Core",
        "version": _version(folder / "VouchCore.csproj", r"<Version>([^<]+)</Version>"),
        "install": "dotnet add package VouchProtocol.Core",
        "registry": "https://www.nuget.org/packages/VouchProtocol.Core",
        "source": "sdks/dotnet/VouchCore",
        "types": types,
    }


def jvm() -> Dict[str, Any]:
    folder = SDKS / "jvm" / "src" / "main" / "java" / "com" / "vouchprotocol" / "core"
    type_re = re.compile(
        r"^public (?:static |final |abstract |sealed |non-sealed )*(?P<kind>class|record|interface|enum) (?P<name>\w+)"
    )
    member_re = re.compile(r"^    public ")
    types: List[Dict[str, Any]] = []
    for path in sorted(folder.glob("*.java")):
        for t in _scan(path, "///", member_re, type_re, "{;", javadoc=True):
            t["file"] = str(path.relative_to(REPO))
            types.append(t)
    version = _version(SDKS / "jvm" / "build.gradle.kts", r'version = "([^"]+)"')
    return {
        "id": "jvm",
        "name": "JVM (Java and Kotlin)",
        "package": "io.github.vouch-protocol:vouch-core",
        "version": version,
        "install": f'implementation("io.github.vouch-protocol:vouch-core:{version}")',
        "registry": "https://central.sonatype.com/artifact/io.github.vouch-protocol/vouch-core",
        "source": "sdks/jvm",
        "types": types,
    }


def swift() -> Dict[str, Any]:
    folder = SDKS / "swift" / "Sources" / "VouchCore"
    # A top-level typealias is listed with its doc comment.
    type_re = re.compile(
        r"^(?:public )(?:final )?(?P<kind>struct|class|enum|extension|protocol|typealias) (?P<name>\w+)"
    )
    member_re = re.compile(r"^    public (?:static |mutating )*(?:func|init|var|let)\b")
    types: List[Dict[str, Any]] = []
    for path in sorted(folder.glob("*.swift")):
        if path.name == "vouch_core.swift":
            continue  # generated UniFFI bindings
        for t in _scan(path, "///", member_re, type_re, "{"):
            t["file"] = str(path.relative_to(REPO))
            types.append(t)
    return {
        "id": "swift",
        "name": "Swift",
        "package": "VouchCore (Swift Package Manager)",
        "version": "",
        "install": '.package(url: "https://github.com/vouch-protocol/vouch-swift", from: "4.0.0")',
        "registry": "https://github.com/vouch-protocol/vouch-swift",
        "source": "sdks/swift",
        "types": types,
    }


def build() -> Dict[str, Any]:
    languages = [dotnet(), jvm(), swift()]
    for lang in languages:
        members = sum(len(t["members"]) for t in lang["types"])
        lang["memberCount"] = members
        lang["undocumented"] = sum(
            1 for t in lang["types"] for m in t["members"] if not m["summary"]
        )
    return {"languages": languages}


if __name__ == "__main__":
    raise SystemExit(main_for(lambda: mark_new("sdks", build()), "sdks.json"))
