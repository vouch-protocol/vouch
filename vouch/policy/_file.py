"""Finding and reading ``vouch-policy.json``.

Kept apart from the validator in :mod:`vouch.policy` so the file rules
(section 6.1 and 6.2 steps 1 and 2 of the policy spec) sit in one place:

1. Open the file as a regular file (no FIFOs or devices), at most 1 MiB.
   Refuse a file that other users can change.
2. Decode UTF-8. Refuse a byte-order mark, lone surrogates, ``NaN``,
   ``Infinity``, duplicate keys, integers longer than 4,300 digits and nesting
   deeper than 64.

Every problem found in the document itself is reported with its JSON pointer,
all together, by :class:`vouch.exceptions.PolicyError`.
"""

from __future__ import annotations

import json
import math
import os
import shlex
import stat
from typing import Any, Dict, List, Mapping, Optional, Tuple

from vouch.exceptions import PolicyError

#: The largest policy file read.
MAX_POLICY_BYTES = 1024 * 1024
#: The deepest nesting read.
MAX_DEPTH = 64
#: The longest integer read, in digits (Python's own int-from-text limit).
MAX_INT_DIGITS = 4300

#: Where guards and servers look when no path is given, after VOUCH_POLICY.
DEFAULT_POLICY_FILES = ("vouch-policy.json", "vouch-policy.yaml", "vouch-policy.yml")
#: The command-line tools also read this file in ``$VOUCH_DIR``.
CLI_POLICY_FILE = "policy.json"


def vouch_dir(env: Optional[Mapping[str, str]] = None) -> str:
    """Vouch Protocol's own folder: ``$VOUCH_DIR``, default ``~/.vouch``."""
    source = os.environ if env is None else env
    value = (source.get("VOUCH_DIR") or "").strip()
    return os.path.expanduser(value) if value else os.path.expanduser("~/.vouch")


def cli_policy_path(env: Optional[Mapping[str, str]] = None) -> str:
    """The command-line tools' personal policy: ``$VOUCH_DIR/policy.json``."""
    return os.path.join(vouch_dir(env), CLI_POLICY_FILE)


def find_policy_file(
    path: Optional[str], env: Mapping[str, str], *, cli: bool = False
) -> Optional[str]:
    """The first place that names a policy: ``path``, ``VOUCH_POLICY``,
    ``./vouch-policy.json`` (``.yaml``, ``.yml``), and for the command-line
    tools ``$VOUCH_DIR/policy.json``. An explicit path or ``VOUCH_POLICY`` is
    returned whether or not it exists, so a typo there is an error rather
    than a silent fall-through. None when nothing is found."""
    if path:
        return os.fspath(path)
    named = (env.get("VOUCH_POLICY") or "").strip()
    if named:
        return named
    for name in DEFAULT_POLICY_FILES:
        if os.path.exists(name):
            return name
    if cli:
        personal = cli_policy_path(env)
        if os.path.exists(personal):
            return personal
    return None


def no_policy_message(*, cli: bool = False) -> str:
    places = "pass one in code (or --policy), set VOUCH_POLICY, or put vouch-policy.json in the working directory"
    if cli:
        places += ", or save one at $VOUCH_DIR/policy.json"
    return f"no policy file: {places}. To write one: vouch policy init --root yourcompany.com"


def _owned_by_another(st: os.stat_result) -> bool:
    return os.name == "posix" and st.st_uid not in (0, os.geteuid())


def _others_can_write(st: os.stat_result) -> bool:
    """True when a user other than the file's owner (and root) can change it."""
    if os.name != "posix":
        return False
    if _owned_by_another(st):
        return True
    mode = st.st_mode
    if mode & stat.S_IWOTH:
        return True
    if mode & stat.S_IWGRP:
        # Group write is harmless only on a private group: the owner's own
        # primary group with no other members.
        try:
            import grp
            import pwd

            owner = pwd.getpwuid(st.st_uid)
            group = grp.getgrgid(st.st_gid)
        except (KeyError, ImportError):
            return True
        if st.st_gid != owner.pw_gid:
            return True
        if any(member != owner.pw_name for member in group.gr_mem):
            return True
        # A user whose primary group it is can write too, member list or not.
        try:
            users = pwd.getpwall()
        except OSError:
            return True
        if any(u.pw_gid == st.st_gid and u.pw_uid != st.st_uid for u in users):
            return True
    return False


def read_policy_bytes(file: str) -> bytes:
    """Read the policy file under the rules of spec 6.2 step 1.

    Raises:
      PolicyError: the file cannot be read, is not a regular file, is larger
        than 1 MiB, or other users can change it.
    """
    try:
        return read_own_file(file, "policy file")
    except FileNotFoundError:
        raise PolicyError(
            f"{file}: there is no such file. To make it: vouch policy init {shlex.quote(file)} "
            "--root yourcompany.com"
        ) from None


def read_own_file(file: str, kind: str) -> bytes:
    """Read a file only this user (or root) can change, under the policy
    file's rules. ``kind`` names it in the errors.

    Raises:
      FileNotFoundError: there is no such file.
      PolicyError: as :func:`read_policy_bytes`.
    """
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    flags |= getattr(os, "O_NOCTTY", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(file, flags)
    except FileNotFoundError:
        raise
    except OSError as exc:
        raise PolicyError(f"{file}: cannot read the {kind} ({type(exc).__name__})") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise PolicyError(f"{file}: cannot read the {kind} (not a regular file)")
        if _others_can_write(st):
            fix = (
                "it belongs to another user"
                if _owned_by_another(st)
                else f"to fix it, run: chmod go-w {shlex.quote(file)}"
            )
            raise PolicyError(f"{file}: {kind} can be changed by other users ({fix})")
        if st.st_size > MAX_POLICY_BYTES:
            raise PolicyError(f"{file}: {kind} is larger than 1 MiB")
        chunks: List[bytes] = []
        total = 0
        while total <= MAX_POLICY_BYTES:
            try:
                chunk = os.read(fd, MAX_POLICY_BYTES + 1 - total)
            except OSError as exc:
                raise PolicyError(
                    f"{file}: cannot read the {kind} ({type(exc).__name__})"
                ) from None
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        raw = b"".join(chunks)
    finally:
        os.close(fd)
    if len(raw) > MAX_POLICY_BYTES:
        raise PolicyError(f"{file}: {kind} is larger than 1 MiB")
    return raw


# -- strict parsing ----------------------------------------------------------------


class _Bad:
    """Stands in for a value the parser refused, so the walk can name where."""

    __slots__ = ("kind",)

    def __init__(self, kind: str) -> None:
        self.kind = kind


_NAN = _Bad("nan")


class _Obj(dict):
    """A JSON object that remembers the keys it saw twice."""

    __slots__ = ("dups",)


def _pairs(pairs: List[Tuple[str, Any]]) -> _Obj:
    out = _Obj()
    out.dups = []
    for key, value in pairs:
        if key in out and key not in out.dups:
            out.dups.append(key)
        out[key] = value
    return out


def _parse_int(text: str) -> int:
    digits = text.lstrip("-")
    if len(digits) > MAX_INT_DIGITS:
        raise ValueError("integer too long")
    return int(text)


def _parse_float(text: str) -> Any:
    value = float(text)
    if math.isinf(value) or math.isnan(value):
        return _NAN
    return value


def _json_depth(text: str) -> int:
    """The deepest bracket nesting of a JSON text, strings skipped."""
    depth = deepest = 0
    in_string = escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch in "[{":
            depth += 1
            if depth > deepest:
                deepest = depth
                if deepest > MAX_DEPTH:
                    return deepest
        elif ch in "]}":
            depth -= 1
    return deepest


def pointer_token(key: Any) -> str:
    """One JSON pointer reference token (RFC 6901 escaping)."""
    return str(key).replace("~", "~0").replace("/", "~1")


def _cut(value: Any) -> str:
    text = str(value)
    return text if len(text) <= 80 else text[:77] + "..."


def _has_lone_surrogate(text: str) -> bool:
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        return True
    return False


def _walk(value: Any, pointer: str, depth: int, errors: List[Tuple[str, str]]) -> Any:
    """Check what the parser could not, return the plain value.

    Reports duplicate keys and NaN/Infinity with their pointers, refuses lone
    surrogates and non-string keys, and turns the parser's markers back into
    plain values (a refused number becomes None, which then fails its type
    check too). ``depth`` counts containers only: a scalar inside the 64th
    container is fine."""
    if isinstance(value, (dict, list)) and depth > MAX_DEPTH:
        raise _TooDeep()
    if isinstance(value, _Bad):
        errors.append((pointer or "/", "NaN and Infinity are not allowed"))
        return None
    if isinstance(value, float) and (math.isnan(value) or math.isinf(value)):
        errors.append((pointer or "/", "NaN and Infinity are not allowed"))
        return None
    if isinstance(value, str):
        if _has_lone_surrogate(value):
            raise _NotText()
        return value
    if isinstance(value, dict):
        for dup in getattr(value, "dups", ()) or ():
            errors.append((pointer or "/", f'duplicate key "{_cut(dup)}"'))
        out: Dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise _NotText()
            if _has_lone_surrogate(key):
                raise _NotText()
            out[key] = _walk(item, f"{pointer}/{pointer_token(key)}", depth + 1, errors)
        return out
    if isinstance(value, list):
        return [
            _walk(item, f"{pointer}/{index}", depth + 1, errors) for index, item in enumerate(value)
        ]
    if isinstance(value, bool) or value is None or isinstance(value, (int, float)):
        return value
    # Anything else (a YAML date, bytes, a set) is not a JSON value.
    raise _NotText()


class _TooDeep(Exception):
    pass


class _NotText(Exception):
    pass


def parse_policy_text(
    raw: bytes, source: str, *, yaml: bool = False
) -> Tuple[Any, List[Tuple[str, str]]]:
    """Decode and parse a policy document.

    Returns:
      (document, problems): the plain document, and the problems found inside
      it as (pointer, message) pairs (duplicate keys, NaN and Infinity).

    Raises:
      PolicyError: the text is not valid JSON or YAML at all, or is nested
        more than 64 levels.
    """
    kind = "YAML" if yaml else "JSON"
    if raw.startswith(b"\xef\xbb\xbf"):
        raise PolicyError(f"{source}: not valid {kind} (it starts with a byte-order mark)")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise PolicyError(f"{source}: not valid {kind} (not UTF-8 text)") from None
    if not yaml and _json_depth(text) > MAX_DEPTH:
        raise PolicyError(f"{source}: nested more than {MAX_DEPTH} levels")
    try:
        if yaml:
            document = _parse_yaml_document(text)
        else:
            document = json.loads(
                text,
                object_pairs_hook=_pairs,
                parse_constant=lambda _name: _NAN,
                parse_int=_parse_int,
                parse_float=_parse_float,
            )
    except RecursionError:
        raise PolicyError(f"{source}: nested more than {MAX_DEPTH} levels") from None
    except _DuplicateYamlKey as exc:
        raise PolicyError(f'{source}: {exc.pointer}: duplicate key "{_cut(exc.key)}"') from None
    except ImportError:
        raise PolicyError(
            f'{source}: not valid YAML (reading YAML needs PyYAML: pip install "vouch-protocol[yaml]", '
            "or write the policy as JSON)"
        ) from None
    except Exception as exc:  # noqa: BLE001 - any parser problem is one plain error
        mark = getattr(exc, "problem_mark", None)  # PyYAML's, counted from 0
        line = mark.line + 1 if mark is not None else getattr(exc, "lineno", None)
        near = f" (near line {line})" if isinstance(line, int) else ""
        if yaml and ("anchor" in str(exc) or "merge key" in str(exc)):
            near = " (anchors, aliases and merge keys are not allowed)"
        raise PolicyError(f"{source}: not valid {kind}{near}") from None
    problems: List[Tuple[str, str]] = []
    try:
        plain = _walk(document, "", 1, problems)
    except _TooDeep:
        raise PolicyError(f"{source}: nested more than {MAX_DEPTH} levels") from None
    except _NotText:
        raise PolicyError(f"{source}: not valid {kind}") from None
    except RecursionError:
        raise PolicyError(f"{source}: nested more than {MAX_DEPTH} levels") from None
    return plain, problems


class _DuplicateYamlKey(Exception):
    def __init__(self, pointer: str, key: Any) -> None:
        super().__init__(str(key))
        self.pointer = pointer
        self.key = key


def _parse_yaml_document(text: str) -> Any:
    """The strict YAML dialect the rules loader uses (no anchors, aliases or
    merge keys, core-schema scalars), with duplicate keys named by pointer."""
    import yaml  # noqa: F401 - ImportError is reported as a plain error

    from vouch.policy.rules import _yaml_loader

    loader_class = _yaml_loader()
    loader = loader_class(text)
    try:
        node = loader.get_single_node()
        if node is None:
            return None
        _check_yaml_keys(node, "", 1)
        return loader.construct_document(node)
    finally:
        loader.dispose()


def _check_yaml_keys(node: Any, pointer: str, depth: int) -> None:
    import yaml

    if isinstance(node, (yaml.MappingNode, yaml.SequenceNode)) and depth > MAX_DEPTH:
        raise _TooDeep()
    if isinstance(node, yaml.MappingNode):
        seen: List[str] = []
        for key_node, value_node in node.value:
            if key_node.tag == "tag:yaml.org,2002:merge":
                raise ValueError("merge keys are not allowed")
            if not isinstance(key_node, yaml.ScalarNode) or key_node.tag != "tag:yaml.org,2002:str":
                raise ValueError("keys must be strings")
            key = key_node.value
            if key in seen:
                raise _DuplicateYamlKey(pointer or "/", key)
            seen.append(key)
            _check_yaml_keys(value_node, f"{pointer}/{pointer_token(key)}", depth + 1)
    elif isinstance(node, yaml.SequenceNode):
        for index, item in enumerate(node.value):
            _check_yaml_keys(item, f"{pointer}/{index}", depth + 1)


def read_policy_document(file: str) -> Tuple[Any, List[Tuple[str, str]]]:
    """Read and parse a policy file. JSON, or YAML when the name ends in
    ``.yaml`` or ``.yml``."""
    raw = read_policy_bytes(file)
    is_yaml = file.lower().endswith((".yaml", ".yml"))
    try:
        return parse_policy_text(raw, file, yaml=is_yaml)
    except _TooDeep:  # pragma: no cover - mapped inside parse_policy_text
        raise PolicyError(f"{file}: nested more than {MAX_DEPTH} levels") from None


def schema_path() -> str:
    """Where the JSON Schema shipped in the package lives."""
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), "vouch-policy-1.json")


__all__ = [
    "CLI_POLICY_FILE",
    "DEFAULT_POLICY_FILES",
    "MAX_DEPTH",
    "MAX_POLICY_BYTES",
    "cli_policy_path",
    "find_policy_file",
    "no_policy_message",
    "parse_policy_text",
    "pointer_token",
    "read_own_file",
    "read_policy_bytes",
    "read_policy_document",
    "schema_path",
    "vouch_dir",
]
