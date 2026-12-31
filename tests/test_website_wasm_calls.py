"""
Every WebAssembly function the website calls is one core/wasm exports.

The site loads the core at run time and describes its calls in types written by
hand, so the TypeScript compiler accepts a name the core no longer has. The demo
then fails only in a visitor's browser.
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Dict, Set

import pytest

REPO = Path(__file__).resolve().parent.parent
SITE = REPO / "website" / "src"
WASM = REPO / "core" / "wasm" / "src" / "lib.rs"

_EXPORT = re.compile(
    r"^#\[wasm_bindgen(?:\((?P<args>[^)]*)\))?\]\n(?:^(?:#\[|//).*\n)*^pub fn (?P<fn>\w+)", re.M
)
_JS_NAME = re.compile(r'js_name\s*=\s*"?(\w+)')
#: core.name(...), core!.name(...) and mod.name(...)
_CALL = re.compile(r"\b(?:core|mod)[!?]?\.(\w+)\(")
#: type Core = {...}, and the names with it: `type SwarmCore = Core & {`
_TYPE = re.compile(r"^(?:export )?type \w*Core = [^{;\n]*\{\n(.*?)^\};", re.M | re.S)
_MEMBER = re.compile(r"^  (\w+)\??: \(", re.M)
#: useCore([...]), and the lists of names a demo passes to it
_NEEDS = re.compile(r"(?:useCore\(|\b(?:NEEDS|KEY_CALLS) = )\[(.*?)\]", re.S)
#: Pick<Core, 'name' | 'name'>
_PICK = re.compile(r"Pick<\w*Core, ([^>]*)>")
_LOADS_CORE = re.compile(r"vouch_core_wasm|core-wasm'|_shared/wasm'|type \w*Core = ")


def _exports(source: str) -> Set[str]:
    names = set()
    for match in _EXPORT.finditer(source):
        js_name = _JS_NAME.search(match["args"] or "")
        names.add(js_name[1] if js_name else match["fn"])
    return names


def _names_used(source: str) -> Set[str]:
    names = set(_CALL.findall(source))
    for block in _TYPE.findall(source):
        names.update(_MEMBER.findall(block))
    for listed in _NEEDS.findall(source) + _PICK.findall(source):
        names.update(re.findall(r"'(\w+)'", listed))
    return names - {"default"}


def _site_files() -> Dict[str, str]:
    files = {}
    for path in sorted(SITE.rglob("*.ts*")):
        text = path.read_text(encoding="utf-8")
        if _LOADS_CORE.search(text):
            files[path.relative_to(SITE).as_posix()] = text
    return files


FILES = _site_files()
EXPORTS = _exports(WASM.read_text(encoding="utf-8"))


@pytest.mark.parametrize("name", FILES)
def test_the_core_exports_every_call(name: str) -> None:
    missing = sorted(_names_used(FILES[name]) - EXPORTS)
    assert not missing, f"core/wasm does not export: {', '.join(missing)}"


def test_the_names_are_found() -> None:
    """The patterns above still find the names, in each way the site writes them."""
    assert {"canonicalize", "issueCredential", "verifyDecision"} <= EXPORTS
    shared = _names_used(FILES["app/demos/_shared/wasm.ts"])
    assert {"generateEd25519", "signDual", "jobRules"} <= shared
    assert "issueCredential" in _names_used(FILES["lib/vouch-core.ts"])
    assert "heartbeatRules" in _names_used(FILES["app/demos/swarm/swarmEngine.ts"])
    assert "verifyWithKeys" in _names_used(FILES["app/demos/delegation/chain.ts"])
    old = "useCore(['generateMldsa44']); core!.mldsa44Sign(x); type A = Pick<Core, 'oldName'>;"
    assert _names_used(old) == {"generateMldsa44", "mldsa44Sign", "oldName"}
