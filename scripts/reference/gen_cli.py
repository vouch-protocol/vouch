"""Generate the command-line reference from the argparse definitions.

Builds the real ``vouch`` parser (by running ``vouch.cli.main`` until the
moment it parses, then stopping), walks every command and flag, and adds the
worked examples from ``vouch/cli/_examples.py`` and the "use it when" notes
from ``vouch/cli/_use_when.py``. The two commands that hand
over to another program get their flags from that program: ``vouch
mcp-signer`` from the MCP signer server's parser, ``vouch media serve`` from
the media server's, and ``vouch sidecar`` from the Go sidecar's flag
definitions in ``go-sidecar/cmd/vouch-sidecar/main.go``. Writes
``website/src/app/reference/_data/cli.json``.

    python3 scripts/reference/gen_cli.py [--check]
"""

from __future__ import annotations

import argparse
import contextlib
import io
import os
import re
from typing import Any, Dict, List, Optional

from _common import REPO, main_for, mark_new

SIDECAR_MAIN = REPO / "go-sidecar" / "cmd" / "vouch-sidecar" / "main.go"
SIDECAR_DIR = SIDECAR_MAIN.parent

#: Help and usage are wrapped at this width, whatever the terminal is.
WIDTH = "100"


class _Parsed(Exception):
    """Raised in place of parsing, carrying the parser that would parse."""

    def __init__(self, parser: argparse.ArgumentParser) -> None:
        super().__init__("parsed")
        self.parser = parser


# Python 3.9 and 3.10 add " (default: %(default)s)" to a BooleanOptionalAction's
# help by themselves, so the same CLI would give different text per version.
_BOOL_DEFAULT_SUFFIX = " (default: %(default)s)"


def _help_text(action: argparse.Action) -> str:
    """The flag's help, the same on every Python version."""
    text = action.help or ""
    if isinstance(action, argparse.BooleanOptionalAction) and text.endswith(_BOOL_DEFAULT_SUFFIX):
        text = text[: -len(_BOOL_DEFAULT_SUFFIX)]
    return text.replace("%(default)s", str(action.default))


@contextlib.contextmanager
def _capture():
    """Make every parse_args / parse_known_args raise _Parsed instead."""
    saved = (argparse.ArgumentParser.parse_args, argparse.ArgumentParser.parse_known_args)

    def stop(self, *args, **kwargs):
        raise _Parsed(self)

    argparse.ArgumentParser.parse_args = stop  # type: ignore[assignment]
    argparse.ArgumentParser.parse_known_args = stop  # type: ignore[assignment]
    try:
        yield
    finally:
        argparse.ArgumentParser.parse_args, argparse.ArgumentParser.parse_known_args = saved


def _clean_env() -> None:
    """Defaults must not depend on whoever runs the generator."""
    for name in list(os.environ):
        if name.startswith("VOUCH_") or name.startswith("OTEL_"):
            del os.environ[name]
    os.environ["COLUMNS"] = WIDTH


def vouch_parser() -> argparse.ArgumentParser:
    """The root ``vouch`` parser, examples attached, exactly as main() builds it."""
    _clean_env()
    import vouch.cli as cli

    with _capture(), contextlib.redirect_stdout(io.StringIO()):
        try:
            cli.main([])
        except _Parsed as got:
            return got.parser
    raise SystemExit("vouch.cli.main did not reach its parser")


class _NoTools:
    """The stand-in server's tool list: the stub keeps no tools."""

    def list_tools(self) -> List[Any]:
        return []


class _StubServer:
    """Stands in for the MCP SDK's server class, which the signer's parser
    does not need, so the reference reads the same with or without it."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        self._tool_manager = _NoTools()

    def __getattr__(self, name: str) -> Any:
        return lambda *a, **k: lambda fn: fn


def mcp_signer_parser() -> Optional[argparse.ArgumentParser]:
    import sys
    import types

    saved = {k: sys.modules.get(k) for k in ("mcp", "mcp.server", "mcp.server.fastmcp")}
    had_signer = "vouch.servers.mcp_signer" in sys.modules
    try:
        try:
            from vouch.servers import mcp_signer
        except ImportError:
            for name in saved:
                sys.modules.pop(name, None)
            sys.modules.pop("vouch.servers.mcp_signer", None)
            fake = {}
            for name in ("mcp", "mcp.server", "mcp.server.fastmcp"):
                fake[name] = sys.modules[name] = types.ModuleType(name)
            fake["mcp.server"].MCPServer = _StubServer  # type: ignore[attr-defined]
            fake["mcp.server.fastmcp"].FastMCP = _StubServer  # type: ignore[attr-defined]
            from vouch.servers import mcp_signer
        with _capture():
            try:
                mcp_signer.main([])
            except _Parsed as got:
                return got.parser
        return None
    finally:
        for name, mod in saved.items():
            if mod is None:
                sys.modules.pop(name, None)
            else:
                sys.modules[name] = mod
        if not had_signer:
            sys.modules.pop("vouch.servers.mcp_signer", None)


def media_serve_parser() -> Optional[argparse.ArgumentParser]:
    try:
        from vouch.servers.media import server
    except ImportError:
        return None
    return server.build_parser()


def _default(action: argparse.Action) -> Any:
    value = action.default
    if value in (None, False, argparse.SUPPRESS) or isinstance(action, argparse._VersionAction):
        return None
    if isinstance(value, (str, int, float, bool)):
        return value
    if isinstance(value, (list, tuple)) and all(isinstance(v, (str, int, float)) for v in value):
        return list(value) or None
    return str(value)


def _option(action: argparse.Action, parser: argparse.ArgumentParser) -> Dict[str, Any]:
    formatter = parser._get_formatter()
    if action.option_strings:
        # Built here, not by argparse: Python 3.13 prints "-n, --count COUNT"
        # where 3.12 prints "-n COUNT, --count COUNT".
        metavar = formatter._format_args(action, action.dest.upper())
        if action.nargs == 0:
            shown = ", ".join(action.option_strings)
        else:
            shown = ", ".join(action.option_strings) + " " + metavar
    else:
        shown = formatter._metavar_formatter(action, action.dest)(1)[0]
    record: Dict[str, Any] = {
        "name": shown,
        "flags": list(action.option_strings),
        "positional": not action.option_strings,
        "help": _help_text(action) if action.help != argparse.SUPPRESS else "",
        "required": bool(action.required) and bool(action.option_strings),
        "repeatable": isinstance(action, (argparse._AppendAction, argparse._CountAction)),
        "takesValue": action.nargs != 0,
    }
    default = _default(action)
    if default is not None and action.nargs != 0:
        record["default"] = default
    if action.choices and not isinstance(action, argparse._SubParsersAction):
        record["choices"] = [str(c) for c in action.choices]
    return record


def _options(parser: argparse.ArgumentParser) -> List[Dict[str, Any]]:
    out = []
    for action in parser._actions:
        if isinstance(action, (argparse._SubParsersAction, argparse._HelpAction)):
            continue
        out.append(_option(action, parser))
    return out


def _usage(parser: argparse.ArgumentParser, prog: Optional[str] = None) -> str:
    """The usage line, with the program named ``prog`` when given."""
    text = re.sub(r"^usage: ", "", parser.format_usage().strip())
    if prog is not None and text.startswith(parser.prog):
        text = prog + text[len(parser.prog) :]
    # One line: the page wraps it to the reader's width.
    return " ".join(text.split())


# -- the Go sidecar's flags --------------------------------------------------------


def _go_constants() -> Dict[str, str]:
    """String and number constants declared in the sidecar's main package."""
    consts: Dict[str, str] = {}
    for path in sorted(SIDECAR_DIR.glob("*.go")):
        if path.name.endswith("_test.go"):
            continue
        for match in re.finditer(
            r"^\s*(?:const\s+)?(\w+)\s*=\s*(\"[^\"\n]*\"|\d+)\s*$", path.read_text(), re.M
        ):
            value = match.group(2)
            consts.setdefault(match.group(1), value.strip('"'))
    return consts


def _go_text(expr: str, consts: Dict[str, str]) -> str:
    """Evaluate a Go string expression made of literals, constants and +."""
    out = []
    for token in re.findall(r'"(?:[^"\\]|\\.)*"|`[^`]*`|[\w.]+(?:\([^)]*\))?', expr):
        if token.startswith('"'):
            out.append(bytes(token[1:-1], "utf-8").decode("unicode_escape"))
        elif token.startswith("`"):
            out.append(token[1:-1])
        else:
            out.append(consts.get(token, token))
    return "".join(out)


def _go_default(expr: str, consts: Dict[str, str]) -> Optional[str]:
    expr = expr.strip()
    m = re.match(r"env\w*\((\w+),\s*(\w+)\)", expr)
    if m:
        return consts.get(m.group(2), m.group(2))
    if expr.startswith("os.Getenv"):
        return None
    if expr in ("false", '""', "0"):
        return None
    if expr.startswith('"'):
        return expr.strip('"')
    return consts.get(expr, expr)


def _split_args(text: str) -> List[str]:
    """Split a Go call's arguments at top-level commas."""
    parts, depth, current, quote = [], 0, "", ""
    for ch in text:
        if quote:
            current += ch
            if ch == quote and not current.endswith("\\" + quote):
                quote = ""
            continue
        if ch in '"`':
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif ch == "," and depth == 0:
            parts.append(current.strip())
            current = ""
            continue
        current += ch
    if current.strip():
        parts.append(current.strip())
    return parts


def sidecar_flags() -> List[Dict[str, Any]]:
    """The Go sidecar's command-line flags, read from main.go."""
    source = SIDECAR_MAIN.read_text()
    consts = _go_constants()
    flags: List[Dict[str, Any]] = []
    seen: Dict[str, Dict[str, Any]] = {}
    for m in re.finditer(r"flag\.(String|Bool|Int|Duration)(Var)?\(", source):
        start = m.end()
        depth, i = 1, start
        while depth and i < len(source):
            if source[i] == '"':
                i = source.index('"', i + 1)
                while source[i - 1] == "\\":
                    i = source.index('"', i + 1)
            elif source[i] == "`":
                i = source.index("`", i + 1)
            elif source[i] == "(":
                depth += 1
            elif source[i] == ")":
                depth -= 1
            i += 1
        args = _split_args(source[start : i - 1])
        if m.group(2):
            args = args[1:]
        name = _go_text(args[0], consts)
        default = _go_default(args[1], consts)
        usage_expr = args[2]
        usage = _go_text(usage_expr, consts)
        metavar = re.search(r"`(\w+)`", usage_expr)
        record: Dict[str, Any] = {
            "name": f"-{name}"
            if m.group(1) == "Bool"
            else f"-{name} {metavar.group(1) if metavar else m.group(1).lower()}",
            "flags": [f"-{name}"],
            "positional": False,
            "help": usage.replace("`", ""),
            "required": False,
            "repeatable": False,
            "takesValue": m.group(1) != "Bool",
        }
        if default is not None:
            record["default"] = default
        if usage in seen:
            # Two names for one flag (-s and -sensitive).
            seen[usage]["flags"].append(f"-{name}")
            seen[usage]["name"] += f", -{name}"
            continue
        seen[usage] = record
        flags.append(record)
    return flags


# -- the walk -------------------------------------------------------------------


def build() -> Dict[str, Any]:
    from vouch.cli._examples import EXAMPLES
    from vouch.cli._use_when import USE_WHEN

    def with_notes(path: str, options: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        notes = USE_WHEN.get(path, {})
        for option in options:
            if option["name"] in notes:
                option["useWhen"] = notes[option["name"]]
        return options

    root = vouch_parser()
    handover = {"mcp-signer": mcp_signer_parser(), "media serve": media_serve_parser()}
    commands: List[Dict[str, Any]] = []

    def walk(parser: argparse.ArgumentParser, path: str, summary: str) -> None:
        subs = [a for a in parser._actions if isinstance(a, argparse._SubParsersAction)]
        real = handover.get(path)
        options = _options(real if real is not None else parser)
        source = "python"
        if path == "sidecar":
            options = sidecar_flags()
            source = "go"
        usage = _usage(real if real is not None else parser, "vouch " + path)
        if path == "sidecar":
            usage = "vouch sidecar [flags]"
        options = with_notes(path, options)
        if path:
            commands.append(
                {
                    "path": path,
                    "summary": summary,
                    "description": (real or parser).description or "",
                    "usage": usage,
                    "group": bool(subs),
                    "source": source,
                    "options": options,
                    "examples": [e._asdict() for e in EXAMPLES.get(path, [])],
                }
            )
        for action in subs:
            helps = {c.dest: c.help or "" for c in action._choices_actions}
            for name, sub in action.choices.items():
                walk(sub, f"{path} {name}".strip(), helps.get(name, ""))

    walk(root, "", "")
    return {
        "program": "vouch",
        "description": root.description or "",
        "usage": _usage(root),
        "globalOptions": with_notes("", _options(root)),
        "commands": commands,
    }


if __name__ == "__main__":
    raise SystemExit(main_for(lambda: mark_new("cli", build()), "cli.json"))
