"""``vouch connect``: set up a connection to a protected MCP server, or stand
between an assistant and that server (:mod:`vouch.servers.connect`)."""

from __future__ import annotations

import argparse
import json
import logging
import os
import re
import shlex
import shutil
import sys
import tempfile
from typing import Any, Dict, List, Mapping, Optional, Tuple

from vouch.cli import _add_to_client, _plain, _settings_of_this_shell
from vouch.exceptions import PolicyError
from vouch.servers import _connection as saved
from vouch.servers._connection import ConnectError

#: The most tools listed on the screen. All of them are in the saved file.
_SHOWN = 100

_SETTING = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)=.*", re.DOTALL)


def cmd_connect(args: argparse.Namespace) -> int:
    from vouch._operator_grant import OperatorGrantError
    from vouch.keys.source import KeySourceError

    try:
        if not args.server:
            return _list()
        if args.save or sys.stdin.isatty():  # a client gives us a pipe
            return _set_up(args)
        return _serve(args)
    except OperatorGrantError as e:
        where = "" if e.path is None else f" ({_plain(e.path)})"
        print(f"Error: {e}{where}", file=sys.stderr)
    except (ConnectError, PolicyError, KeySourceError) as e:
        print(f"Error: {e}", file=sys.stderr)
    except KeyboardInterrupt:
        return 130
    return 1


def _list() -> int:
    held = saved.saved()
    if not held:
        print("Nothing is saved yet. To connect: vouch connect https://tools.example.org/mcp")
        return 0
    for name, connection, why in held:
        if connection is None:
            print(f"{name}\n   Cannot be used: {_plain(why)}")
        else:
            print(f"{name}\n   {_where(connection)}")
    print(f"To take one out, delete its file in {_plain(saved.folder())}")
    return 0


def _where(connection: Mapping[str, Any]) -> str:
    """Where the server is, for the screen: a setting in the command, such as
    ``API_KEY=...``, is shown without its value."""
    command = connection.get("command")
    if command is None:
        return _plain(connection["url"])
    return _plain(shlex.join(_SETTING.sub(r"\1=...", word) for word in command))


# -- which server, and how to sign for it -------------------------------------------


def _which(args: argparse.Namespace) -> Tuple[Dict[str, Any], str]:
    """The connection these words name, with what is saved for it, and the
    words that name it again."""
    words = list(args.server)
    first = words[0]
    if len(words) == 1 and saved.is_name(first):
        try:
            return saved.read(first), first
        except FileNotFoundError:
            pass
    if len(words) == 1 and "://" in first:
        server: Dict[str, Any] = {"url": saved.server_url(first)}
        again = shlex.quote(first)
    else:
        program = shutil.which(os.path.expanduser(first))
        if program is None:
            raise ConnectError(
                f"no saved connection and no program is called {_plain(first)}. To connect: vouch "
                "connect https://tools.example.org/mcp, or vouch connect -- python3 server.py"
            )
        # The assistant starts it from another folder, and with another PATH.
        server = {"command": [os.path.abspath(program), *words[1:]], "cwd": os.getcwd()}
        again = f"-- {shlex.join(words)}"
    name = saved.name_of(server)
    return (server, again) if name is None else (saved.read(name), name)


def _with_options(connection: Dict[str, Any], args: argparse.Namespace) -> Dict[str, Any]:
    files = {"cert": args.cert, "certKey": args.cert_key, "ca": args.ca}
    if any(files.values()) and connection.get("url") is None:
        raise ConnectError("--cert, --cert-key and --ca are for a server at a web address")
    given = {n: os.path.abspath(os.path.expanduser(f)) for n, f in files.items() if f}
    if "certKey" in given and "cert" not in {**connection, **given}:
        raise ConnectError("--cert-key goes with --cert")
    if "cert" in given and "certKey" not in given:
        connection = {n: v for n, v in connection.items() if n != "certKey"}
    return {**connection, **given}


def _templates(args: argparse.Namespace) -> Dict[str, Dict[str, Any]]:
    """What ``--resource TOOL=TEMPLATE`` says, for each tool. ``{}`` for one
    with nothing after the ``=``: back to what the server says."""
    from vouch._template import check_resource

    out: Dict[str, Dict[str, Any]] = {}
    for text in args.resource or []:
        tool, equals, template = text.partition("=")
        if not equals or not tool:
            raise ConnectError(
                f"--resource takes TOOL=TEMPLATE, such as 'read_report=reports/{{path}}', not "
                f"{_plain(text)!r}"
            )
        try:
            if template:
                check_resource(template, None, tool)
        except (TypeError, ValueError) as e:
            raise ConnectError(f"--resource {_plain(e)}") from None
        out[tool] = {"resource": template, "yours": True} if template else {}
    return out


def _policy(args: argparse.Namespace) -> Any:
    """The policy to sign inside, or None. One that only lies in this folder is
    not used: it is usually the server's."""
    from vouch.policy import load_policy
    from vouch.policy._revoked import RevokedList

    if args.policy:
        os.environ["VOUCH_POLICY"] = args.policy
    named = (os.environ.get("VOUCH_POLICY") or "").strip()
    if not named:
        return None
    path = os.path.abspath(os.path.expanduser(named))
    os.environ["VOUCH_POLICY"] = path
    policy = load_policy(path)
    revoked = RevokedList.of(policy)
    if revoked is not None:
        revoked.at_start()  # one that cannot be used stops the start
    return policy


def _granted_target() -> Optional[str]:
    """The one target the grant VOUCH_GRANT names is for, or None."""
    from vouch._operator_grant import OperatorGrantError, signer_grant
    from vouch.autosign import _parent_intent

    try:
        target = _parent_intent(signer_grant(None).parent).get("target")
    except OperatorGrantError:
        return None
    if isinstance(target, list) and len(target) == 1:
        target = target[0]
    return target if isinstance(target, str) and target and "*" not in target else None


# -- in a terminal -------------------------------------------------------------------


def _set_up(args: argparse.Namespace) -> int:
    from vouch._operator_grant import GRANT_ENV, grant_at_start
    from vouch.autosign import NO_IDENTITY_PROBLEM, identity_problem, resolve_signer
    from vouch.servers import connect

    before, _again = _which(args)
    connection = _with_options(before, args)
    saved.use_settings(connection)
    policy = _policy(args)
    signer = resolve_signer()
    if signer is None:
        raise ConnectError(identity_problem() or NO_IDENTITY_PROBLEM)
    did = signer.get_did()
    source = os.environ.get(GRANT_ENV)
    if source is not None:
        os.environ[GRANT_ENV] = grant_at_start(source, did)
    seen = _look(connection)
    target = args.target or connection.get("target") or _granted_target()
    if target is None:
        raise ConnectError(_say_the_target(args, seen))
    settings, secret = _settings_of_this_shell(did)
    for name in (GRANT_ENV, "VOUCH_POLICY"):
        if os.environ.get(name):
            settings[name] = os.environ[name]
    held = before.get("tools", {})
    tools = _tools(args, seen, held)
    connection.update({"target": target, "settings": settings, "tools": tools})
    connection.pop("version", None)
    name = saved.save(connection, args.name)

    print(f"Connected to {_plain(target)} ({_where(connection)})")
    by = connect.CallSigner(target, tools, policy=policy)
    asks = {t.get("name") for t in seen.tools if connect.keeps_to_itself(t)}
    _show(by, tools, held if "target" in before else None, asks)
    if source is not None:
        print(f"   Under the grant {_plain(os.environ[GRANT_ENV])}")
    else:
        print(f"   Under no grant. To use one: {GRANT_ENV}=grant.json vouch connect {name}")
    if policy is not None:
        print(f"   Inside the policy {_plain(policy.source)}")
    if seen.target is not None and seen.target != target:
        print(
            f"   The server says that it is {json.dumps(_plain(seen.target), ensure_ascii=False)}, "
            "so it will refuse calls signed for another name. If that is the server you mean: "
            f"vouch connect {name} --target {shlex.quote(_plain(seen.target))}"
        )
    print(f"Saved as {name}. Add it to your assistant:")
    # The rest is in the saved file.
    own = {n: value for n, value in settings.items() if n == "VOUCH_DIR"}
    for client in ("Codex", "Claude Code"):
        print(f"   {client}: {_add_to_client(client, name, f'connect {name}', own)}")
    if secret:
        print(
            f"   It also needs {' and '.join(secret)}, which you have set here. These lines leave "
            "out a secret: give it to the assistant's settings yourself"
        )
    return 0


def _look(connection: Mapping[str, Any]) -> Any:
    """What the server offers. What a started one writes in its log is shown
    only when it does not come up."""
    from vouch.servers import connect

    connect.logger.setLevel(logging.ERROR)
    with tempfile.TemporaryFile("w+", errors="replace") as log:
        try:
            return connect.run(lambda: connect.look(connection, log))
        except ConnectError as e:
            log.seek(0)
            last = [_plain(line) for line in log.read()[-4000:].splitlines()[-20:] if line.strip()]
            raise ConnectError("\n   ".join([_plain(e), *last])) from None


def _say_the_target(args: argparse.Namespace, seen: Any) -> str:
    says = _plain(seen.target or seen.name)
    words = list(args.server)
    command = shlex.quote(words[0]) if "://" in words[0] else f"-- {shlex.join(words)}"
    return (
        "say which server this is, by the name its owner uses, so that nobody else can use what "
        f"you sign: --target NAME. This one calls itself {says!r}. If that is right: vouch connect "
        f"--target {shlex.quote(says)} {command}"
    )


def _tools(
    args: argparse.Namespace, seen: Any, held: Mapping[str, Mapping[str, Any]]
) -> Dict[str, Dict[str, Any]]:
    """What each tool's calls are signed for: what ``--resource`` says, now or
    when it was saved, else what the server says now, which the screen shows."""
    from vouch.servers.connect import published

    given = _templates(args)
    chosen = {tool: spec for tool, spec in held.items() if spec.get("yours")}
    out = {t["name"]: published(t) for t in seen.tools if isinstance(t.get("name"), str)}
    for tool in given:
        if tool not in out:
            raise ConnectError(f"--resource {_plain(tool)}=...: the server has no such tool")
    for tool, spec in {**chosen, **given}.items():
        if tool in out and spec:
            out[tool] = {**out[tool], "resource": spec["resource"], "yours": True}
    return out


def _words(spec: Mapping[str, Any]) -> str:
    text = _plain(spec["resource"]) if spec.get("resource") else "its arguments"
    if spec.get("amount"):
        text += f", and spends its {_plain(spec['amount'])}"
    return text


def _show(
    by: Any,
    tools: Mapping[str, Mapping[str, Any]],
    before: Optional[Mapping[str, Any]],
    asks: Any = (),
) -> None:
    """Each tool, what its calls are signed for, and what changed since the
    owner last saw it. For a tool in ``asks``, only the server's owner can tell
    what to sign."""
    if not tools:
        print("   It has no tools")
        return
    width = min(max(len(_plain(name)) for name in tools), 32)
    for name in list(tools)[:_SHOWN]:
        notes: List[str] = []
        if before is not None and name not in before:
            notes.append("new")
        elif before is not None and _words(before[name]) != _words(tools[name]):
            notes.append(f"was: {_words(before[name])}")
        if tools[name].get("yours"):
            notes.append("your choice")
        elif name in asks:
            notes.append(
                "the server wants something else: ask its owner, and say it with "
                f"--resource {shlex.quote(_plain(name) + '=TEMPLATE')}"
            )
        notes.append(by.outside(name))
        note = "; ".join(filter(None, notes))
        print(
            f"   {_plain(name):<{width}}  signed for {_words(tools[name])}"
            + (f"  ({note})" if note else "")
        )
    if len(tools) > _SHOWN:
        print(f"   and {len(tools) - _SHOWN} more")
    gone = [_plain(name) for name in before or {} if name not in tools]
    if gone:
        print(f"   No longer there: {', '.join(gone[:_SHOWN])}")


# -- for the assistant ----------------------------------------------------------------


def _serve(args: argparse.Namespace) -> int:
    from vouch._operator_grant import GRANT_ENV, OperatorGrantError, grant_at_start
    from vouch.autosign import NO_IDENTITY_PROBLEM, identity_problem, resolve_signer
    from vouch.servers import connect

    # Only messages go to stdout.
    logging.basicConfig(
        level=logging.WARNING, stream=sys.stderr, format="vouch connect: %(message)s"
    )
    connection, again = _which(args)
    connection = _with_options(connection, args)
    saved.use_settings(connection)
    policy = _policy(args)
    target = args.target or connection.get("target") or _granted_target()
    if target is None:
        raise ConnectError(
            "say which server this is, by the name its owner uses: --target NAME. Or run this in "
            "a terminal once, to set it up"
        )
    signer = resolve_signer()
    if signer is None:
        logging.getLogger("vouch.connect").warning(
            "%s. No call is signed until that is put right",
            identity_problem() or NO_IDENTITY_PROBLEM,
        )
    source = os.environ.get(GRANT_ENV)
    if source is not None:
        try:
            grant_at_start(source, None if signer is None else signer.get_did())
        except OperatorGrantError as e:
            where = "" if e.path is None else f" ({_plain(e.path)})"
            logging.getLogger("vouch.connect").warning(
                "%s%s. No call is signed until that is put right", e, where
            )
    tools = dict(connection.get("tools", {}))
    for tool, spec in _templates(args).items():
        tools[tool] = {**tools.get(tool, {}), **spec}  # here nothing after the = changes nothing
    by = connect.CallSigner(target, tools, policy=policy, set_up=f"vouch connect {again}")
    if connect.run(lambda: connect.serve(connection, by)):
        return 0
    print(
        "No MCP client is at the other end. Your assistant starts this command itself. To set "
        f"the connection up from a script: vouch connect --save {again}",
        file=sys.stderr,
    )
    return 1


__all__ = ["cmd_connect"]
