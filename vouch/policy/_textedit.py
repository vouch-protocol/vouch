"""Changing a few words of a policy file and leaving the rest as it was written:
comments, spacing, the order of the keys and the line endings.

Each function proposes new texts, best first. The caller reads every one back
and uses the first that means exactly what was asked for, so a proposal that
misread the file is never written.
"""

from __future__ import annotations

import json
import re
from json.decoder import scanstring  # type: ignore[attr-defined]
from typing import Any, Dict, Iterator, List, Optional, Tuple

_Span = Tuple[int, int]
_SPACE = " \t\r\n"


def _skip(text: str, at: int) -> int:
    while text[at] in _SPACE:
        at += 1
    return at


def _value_end(text: str, at: int) -> int:
    return json.JSONDecoder().raw_decode(text, at)[1]


def _json_parts(text: str, at: int) -> Tuple[List[Tuple[str, _Span, _Span]], int]:
    """The members of the object, or the items of the array, that starts at
    ``at``: ``(name, span of the whole part, span of its value)``, and where
    the closing bracket is."""
    is_object = text[at] == "{"
    parts: List[Tuple[str, _Span, _Span]] = []
    here = _skip(text, at + 1)
    while text[here] not in "}]":
        start, name = here, ""
        if is_object:
            name, here = scanstring(text, here + 1)
            here = _skip(text, _skip(text, here) + 1)  # past the colon
        end = _value_end(text, here)
        if not is_object:
            name = json.loads(text[here:end]) if text[here] == '"' else ""
        parts.append((name, (start, end), (here, end)))
        here = _skip(text, end)
        if text[here] == ",":
            here = _skip(text, here + 1)
    return parts, here


def _json_member(text: str, at: int, name: str) -> Optional[int]:
    """Where the value of ``name`` starts in the object at ``at``."""
    for found, _, value in _json_parts(text, at)[0]:
        if found == name:
            return value[0]
    return None


def _json_insert(text: str, at: int, part: str) -> str:
    """``part`` as the last one in the object or array at ``at``, on a line of
    its own when the others are."""
    parts, close = _json_parts(text, at)
    if not parts:
        return text[: at + 1] + part + text[close:]
    first, last = parts[0][1][0], parts[-1][1][1]
    gap = text[at + 1 : first]
    if len(parts) > 1:
        gap = text[parts[-2][1][1] : parts[-1][1][0]].lstrip(_SPACE)[1:] or gap
    return text[:last] + "," + (gap or " ") + part + text[last:]


def _json_remove(text: str, at: int, name: str) -> str:
    parts, close = _json_parts(text, at)
    for i, (found, (start, end), _) in enumerate(parts):
        if found != name:
            continue
        if len(parts) == 1:
            return text[: at + 1] + text[close:]
        if i + 1 < len(parts):
            return text[:start] + text[parts[i + 1][1][0] :]
        return text[: parts[i - 1][1][1]] + text[end:]
    return text


def json_with_root(text: str, root: str) -> Iterator[str]:
    """``text`` with ``root`` added to ``trust.roots``."""
    top, quoted = _skip(text, 0), json.dumps(root, ensure_ascii=False)
    trust = _json_member(text, top, "trust")
    if trust is None:
        yield _json_insert(text, top, f'"trust": {{"roots": [{quoted}]}}')
        return
    if text[trust] != "{":  # null
        yield f'{text[:trust]}{{"roots": [{quoted}]}}{text[_value_end(text, trust) :]}'
        return
    roots = _json_member(text, trust, "roots")
    if roots is None:
        yield _json_insert(text, trust, f'"roots": [{quoted}]')
    else:
        yield _json_insert(text, roots, quoted)


def json_without(text: str, written: List[Tuple[str, str]], emptied: List[str]) -> Iterator[str]:
    """``text`` without some entries of ``trust``: ``written`` holds
    ``(member of trust, entry as it is in the file)``, ``emptied`` the members
    of ``trust`` to leave out afterwards."""
    trust = _json_member(text, _skip(text, 0), "trust")
    if trust is None:
        return
    for member, entry in written:
        at = _json_member(text, trust, member)
        if at is not None and text[at] in "[{":
            text = _json_remove(text, at, entry)
    for member in emptied:
        text = _json_remove(text, trust, member)
    yield text


def json_with_rule(text: str, rule: Dict[str, Any]) -> Iterator[str]:
    """``text`` with the entries of ``rule`` in the rule its DID has already,
    or with ``rule`` as the last one."""
    top, whole = _skip(text, 0), json.dumps(rule, ensure_ascii=False)
    rules = _json_member(text, top, "rules")
    if rules is None:
        yield _json_insert(text, top, f'"rules": [{whole}]')
        return
    for _, (start, end), _ in _json_parts(text, rules)[0]:
        if json.loads(text[start:end]).get("did") == rule["did"]:
            allow = _json_member(text, start, "allow")
            for entry in rule["allow"] if allow is not None else ():
                text = _json_insert(text, allow, json.dumps(entry, ensure_ascii=False))
            yield text
            return
    yield _json_insert(text, rules, whole)


# One value on a line: in double quotes, in single quotes, or bare (YAML).
_ONE_VALUE = (
    r"""(?:"(?:[^"\\\n]|\\.)*"|'[^'\n]*'|[^\s"'#,{}][^\n#,{}]*?)(?=[ \t]*(?:[,}#\r\n]|$))"""
)


def _in_its_place(text: str, name: str, value: str) -> Iterator[str]:
    """``text`` with another value where ``name`` has one now."""
    where = re.compile(rf"""(["']?{re.escape(name)}["']?[ \t]*:[ \t]*){_ONE_VALUE}""")
    for found in where.finditer(text):
        new = found[1] + json.dumps(value, ensure_ascii=False)
        yield text[: found.start()] + new + text[found.end() :]


def json_with_check(text: str, name: str, value: str) -> Iterator[str]:
    """``text`` with ``checks.<name>`` set to ``value``."""
    yield from _in_its_place(text, name, value)
    top, member = _skip(text, 0), f"{json.dumps(name)}: {json.dumps(value, ensure_ascii=False)}"
    checks = _json_member(text, top, "checks")
    if checks is None:
        yield _json_insert(text, top, f'"checks": {{{member}}}')
    elif text[checks] == "{":
        yield _json_insert(text, checks, member)
    else:  # null
        yield f"{text[:checks]}{{{member}}}{text[_value_end(text, checks) :]}"


# -- YAML, line by line ----------------------------------------------------------

_TRUST = re.compile(r"^trust:[ \t]*(?:null|~|\{[ \t]*\})?[ \t]*(#.*)?$")
_FLOW = re.compile(r"^([ \t]*(roots|issuers):[ \t]*\[)([^\]#]*?)[ \t]*(\].*)$")


def _lines(text: str) -> Tuple[List[str], str]:
    newline = "\r\n" if "\r\n" in text else "\n"
    return text.split(newline), newline


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _blank(line: str) -> bool:
    return not line.strip() or line.lstrip().startswith("#")


def _block_end(lines: List[str], at: int, deeper_than: int) -> int:
    """The line after the last one that belongs to the key on line ``at``.
    A list may start in the column of its key."""
    end = at + 1
    for i in range(at + 1, len(lines)):
        if _blank(lines[i]):
            continue
        dash = lines[i].lstrip().startswith("- ")
        if _indent(lines[i]) > deeper_than or (dash and _indent(lines[i]) == deeper_than):
            end = i + 1
        else:
            break
    return end


def yaml_with_root(text: str, root: str) -> Iterator[str]:
    """``text`` with ``root`` added to ``trust.roots``."""
    lines, newline = _lines(text)

    def put(at: int, *new: str) -> str:
        return newline.join([*lines[:at], *new, *lines[at:]])

    for i, line in enumerate(lines):
        flow = _FLOW.match(line)
        if flow and flow[2] == "roots":  # roots: [a, b]
            held = f"{flow[3].rstrip(', ')}, " if flow[3].strip() else ""
            yield newline.join([*lines[:i], f"{flow[1]}{held}{root}{flow[4]}", *lines[i + 1 :]])
        elif re.match(r"^[ \t]*roots:[ \t]*(#.*)?$", line):
            end = _block_end(lines, i, _indent(line))
            items = [x for x in lines[i + 1 : end] if x.lstrip().startswith("- ")]
            column = _indent(items[0]) if items else _indent(line) + 2
            yield put(end, f"{' ' * column}- {root}")
    for i, line in enumerate(lines):
        if not _TRUST.match(line):
            continue
        inside = [x for x in lines[i + 1 : _block_end(lines, i, 0)] if not _blank(x)]
        pad = " " * (_indent(inside[0]) if inside else 2)
        note = f"  {_TRUST.match(line)[1]}" if _TRUST.match(line)[1] else ""  # type: ignore[index]
        new = [f"trust:{note}", f"{pad}roots:", f"{pad}  - {root}"]
        yield newline.join([*lines[:i], *new, *lines[i + 1 :]])
    body = text if text.endswith(("\n", "\r")) or not text else text + newline
    yield body + newline.join(["trust:", "  roots:", f"    - {root}", ""])


def yaml_with_rule(text: str, rule: Dict[str, Any]) -> Iterator[str]:
    """``text`` with the entries of ``rule`` in the rule its DID has already,
    or with ``rule`` as the last one."""
    lines, newline = _lines(text)
    top = next((i for i, line in enumerate(lines) if re.match(r"rules:[ \t]*(#.*)?$", line)), None)
    if top is None:
        new = [f"  {line}" for line in _yaml_block([rule])]
        yield newline.join([*lines, "rules:", *new, ""])
        return

    def added(items: int, entries: List[Any]) -> str:
        """``entries`` at the end of the list that starts at line ``items``."""
        margin = " " * _indent(lines[items])
        end = items
        for i in range(items, len(lines)):
            if _blank(lines[i]):
                continue
            own = _indent(lines[i])
            if own < len(margin) or (own == len(margin) and not lines[i].lstrip().startswith("-")):
                break
            end = i
        new = [margin + line for line in _yaml_block(entries)]
        return newline.join([*lines[: end + 1], *new, *lines[end + 1 :]])

    quoted = re.escape(rule["did"])
    own_did = re.compile(rf"^[ \t]*(?:-[ \t]+)?did:[ \t]*([\"']?){quoted}\1[ \t]*(#.*)?$")
    for i, line in enumerate(lines):
        if own_did.match(line):
            for j in range(i + 1, len(lines)):
                if re.match(r"^[ \t]*allow:[ \t]*(#.*)?$", lines[j]):
                    first = next(
                        (k for k in range(j + 1, len(lines)) if not _blank(lines[k])), None
                    )
                    if first is not None:
                        yield added(first, rule["allow"])
                    break
    first = next((k for k in range(top + 1, len(lines)) if not _blank(lines[k])), None)
    if first is not None:
        yield added(first, [rule])


def yaml_with_check(text: str, name: str, value: str) -> Iterator[str]:
    """``text`` with ``checks.<name>`` set to ``value``."""
    yield from _in_its_place(text, name, value)
    lines, newline = _lines(text)
    member = f"{name}: {json.dumps(value, ensure_ascii=False)}"
    for i, line in enumerate(lines):
        if re.match(r"^checks:[ \t]*(#.*)?$", line):
            inside = [x for x in lines[i + 1 : _block_end(lines, i, 0)] if not _blank(x)]
            pad = " " * (_indent(inside[0]) if inside else 2)
            yield newline.join([*lines[: i + 1], pad + member, *lines[i + 1 :]])
    body = text if text.endswith(("\n", "\r")) or not text else text + newline
    yield body + newline.join(["checks:", f"  {member}", ""])


def yaml_without(text: str, written: List[Tuple[str, str]], emptied: List[str]) -> Iterator[str]:
    """``text`` without some entries of ``trust`` (see :func:`json_without`)."""
    lines, newline = _lines(text)
    members, plain = {member for member, _ in written}, {entry for _, entry in written}
    entries = "|".join(re.escape(entry) for _, entry in written)
    item = re.compile(rf"^[ \t]*-[ \t]+(?P<q>[\"']?)(?:{entries})(?P=q)[ \t]*(#.*)?$")
    pinned = re.compile(rf"^[ \t]*(?P<q>[\"']?)(?:{entries})(?P=q):[ \t]")
    kept: List[str] = []
    inside, column = "", 0
    for line in lines:
        key = re.match(r"^[ \t]*([A-Za-z]+):[ \t]*(#.*)?$", line)
        if key and key[1] in members:
            inside, column = key[1], _indent(line)
        elif inside and not _blank(line):
            dash = line.lstrip().startswith("- ")
            if _indent(line) < column or (_indent(line) == column and not dash):
                inside = ""
        if inside and (item.match(line) or (inside == "keys" and pinned.match(line))):
            continue
        flow = _FLOW.match(line)
        if flow and flow[2] in members:  # roots: [a, b]
            held = [x.strip() for x in flow[3].split(",")]
            rest = [x for x in held if x.strip("\"'") not in plain]
            line = f"{flow[1]}{', '.join(rest)}{flow[4]}"
        kept.append(line)
    yield newline.join(kept)
    gone = re.compile(rf"^[ \t]*(?:{'|'.join(map(re.escape, emptied)) or '(?!)'}):")
    yield newline.join(line for line in kept if not gone.match(line))


def document_text(document: Dict[str, Any], *, yaml: bool) -> str:
    """A whole document as the text of a file."""
    if yaml:
        return "".join(line + "\n" for line in _yaml_block(document))
    return json.dumps(document, indent=2, ensure_ascii=False) + "\n"


def _yaml_block(value: Any) -> List[str]:
    """Plain block YAML, its strings in double quotes."""
    lines: List[str] = []
    for key, item in value.items() if isinstance(value, dict) else enumerate(value):
        name = (
            f"{json.dumps(key) if key.startswith('$') else key}:" if isinstance(key, str) else "-"
        )
        if not isinstance(item, (dict, list)) or not item:
            lines.append(f"{name} {json.dumps(item, ensure_ascii=False)}")
            continue
        inner = _yaml_block(item)
        if name == "-":
            lines += [f"- {inner[0]}", *(f"  {line}" for line in inner[1:])]
        else:
            lines += [name, *(f"  {line}" for line in inner)]
    return lines


__all__ = [
    "document_text",
    "json_with_check",
    "json_with_root",
    "json_with_rule",
    "json_without",
    "yaml_with_check",
    "yaml_with_root",
    "yaml_with_rule",
    "yaml_without",
]
