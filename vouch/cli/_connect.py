"""``vouch connect``: set up a connection to a protected MCP server, or stand
between an AI assistant and that server (:mod:`vouch.servers.connect`)."""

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

from vouch._paths import path_as_found, path_as_written
from vouch.cli import (
    _NEVER_SAVED,
    _add_to_client,
    _plain,
    _settings_of_this_shell,
    _vouch_program,
)
from vouch.exceptions import PolicyError
from vouch.cli import _help_line
from vouch.servers import _connection as saved
from vouch.servers._connection import ConnectError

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
        # These know their help by their kind (a connection, a policy); for any
        # other, the command line finds it from the error line.
        _help_line.say(getattr(e, "help", None))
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
    ``API_KEY=...``, is shown without its value, and so is what an address
    holds after a ``?``."""
    command = connection.get("command")
    if command is None:
        return _plain(saved.shown_address(connection["url"]))
    return _plain(shlex.join(_SETTING.sub(r"\1=...", word) for word in command))


# -- which server, and how to sign for it -------------------------------------------


def _which(args: argparse.Namespace) -> Tuple[Dict[str, Any], Optional[str]]:
    """The connection these words name, with what is saved for it, and the name
    it is saved under, if it is."""
    words = list(args.server)
    first = words[0]
    if len(words) == 1 and saved.is_name(first):
        try:
            return saved.read(first), first
        except FileNotFoundError:
            pass
    if len(words) == 1 and "://" in first:
        server: Dict[str, Any] = {"url": saved.server_url(first)}
    else:
        # The AI assistant starts it from another folder, and with another PATH.
        server = {"command": _full_paths(words), "cwd": os.getcwd()}
    name = saved.name_of(server)
    return (server, None) if name is None else (saved.read(name), name)


def _full_paths(words: List[str]) -> List[str]:
    """A command with its program named by its full path, and the program that
    ``env NAME=VALUE ...`` starts too."""
    out = list(words)
    for place, word in enumerate(words):
        program = shutil.which(os.path.expanduser(word))
        if program is None:
            if place:
                return out  # env says so itself
            raise ConnectError(
                f"no saved connection and no program is called {_plain(word)}. To connect: vouch "
                "connect https://tools.example.org/mcp, or vouch connect -- python3 server.py"
            )
        out[place] = path_as_found(program)
        if os.path.basename(word) != "env":
            return out
        break
    for place, word in enumerate(words[1:], 1):
        if _SETTING.match(word) is None:
            if not word.startswith("-"):
                program = shutil.which(os.path.expanduser(word))
                out[place] = word if program is None else path_as_found(program)
            break
    return out


def _command(args: argparse.Namespace, target: str, settings: Mapping[str, str]) -> str:
    """This command again, with every option and setting it had, and
    ``target``."""
    options = {
        "--target": target,
        "--name": args.name,
        "--policy": args.policy,
        "--cert": args.cert,
        "--cert-key": args.cert_key,
        "--ca": args.ca,
    }
    words = ["vouch", "connect"]
    for option, value in options.items():
        words += [] if value is None else [option, value]
    for text in args.resource or []:
        words += ["--resource", text]
    words += ["--save"] if args.save else []
    words += args.server if "://" in args.server[0] else ["--", *args.server]
    given = {name: value for name, value in settings.items() if name in os.environ}
    for name in ("VOUCH_GRANT",) if args.policy else ("VOUCH_GRANT", "VOUCH_POLICY"):
        if os.environ.get(name):
            given[name] = os.environ[name]
    return "".join(f"{n}={shlex.quote(value)} " for n, value in given.items()) + shlex.join(words)


def _with_options(connection: Dict[str, Any], args: argparse.Namespace) -> Dict[str, Any]:
    files = {"cert": args.cert, "certKey": args.cert_key, "ca": args.ca}
    if any(files.values()) and connection.get("url") is None:
        raise ConnectError("--cert, --cert-key and --ca are for a server at a web address")
    given = {n: path_as_found(os.path.expanduser(f)) for n, f in files.items() if f}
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
    path = path_as_written(os.path.expanduser(named))
    os.environ["VOUCH_POLICY"] = path
    policy = load_policy(path)
    revoked = RevokedList.of(policy)
    if revoked is not None:
        revoked.at_start()  # one that cannot be used stops the start
    return policy


def _stamp(path: Optional[str] = None) -> Any:
    """What changes with the policy file (``path``, else ``VOUCH_POLICY``)."""
    named = (path or os.environ.get("VOUCH_POLICY") or "").strip()
    try:
        found = os.stat(os.path.expanduser(named)) if named else None
    except OSError:
        return named, None
    return named and found and (found.st_mtime_ns, found.st_size, found.st_ino)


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
    from vouch._operator_grant import GRANT_ENV, ends_at, grant_at_start
    from vouch.autosign import NO_IDENTITY_PROBLEM, identity_problem, resolve_signer
    from vouch.servers import connect

    before, _name = _which(args)
    connection = _with_options(before, args)
    saved.use_settings(connection)
    policy = _policy(args)
    signer = resolve_signer()
    if signer is None:
        raise ConnectError(identity_problem() or NO_IDENTITY_PROBLEM)
    did = signer.get_did()
    here = _settings_of_this_shell(did)
    if here is None:
        raise ConnectError(_NEVER_SAVED)
    settings, secret = here.settings, here.secret
    source = os.environ.get(GRANT_ENV)
    if source is not None:
        os.environ[GRANT_ENV] = grant_at_start(source, did)
    seen = _look(connection)
    target = args.target or connection.get("target") or _granted_target()
    if target is None:
        raise ConnectError(_say_the_target(args, seen, settings, secret))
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
        grant = os.environ[GRANT_ENV]
        ends = ends_at(grant)
        print(f"   Under the grant {_plain(grant)}" + (ends and f". It ends {ends}"))
    else:
        print(f"   Under no grant. To use one: {GRANT_ENV}=grant.json vouch connect {name}")
    if policy is not None:
        print(f"   Inside the policy {_plain(path_as_found(policy.source))}")
    if not seen.checks:
        print(
            "   This server does not say that it checks signatures. If it does not, whoever can "
            "reach it can use its tools, and signing changes nothing. Ask its owner"
        )
    if seen.target is not None and seen.target != target:
        print(
            f"   The server says that it is {json.dumps(_plain(seen.target), ensure_ascii=False)}, "
            "so it will refuse calls signed for another name. If that is the server you mean: "
            f"vouch connect {name} --target {shlex.quote(_plain(seen.target))}"
        )
    print(f"Saved as {name}. Add it to your AI assistant:")
    # The rest is in the saved file.
    own = {n: value for n, value in settings.items() if n == "VOUCH_DIR"}
    for setting, value in _way_out(connection).items():
        if "@" in value:  # a password
            secret.append(setting)
        else:
            own[setting] = value
    for client in ("Codex", "Claude Code"):
        print(f"   {client}: {_add_to_client(client, name, f'connect {name}', own)}")
    also = "".join(f", with the setting {n}={value}" for n, value in own.items())
    print(
        f"   Another MCP client: the command {_vouch_program()} with the arguments connect "
        f"{name}{also}"
    )
    if secret:
        print(
            f"   It also needs {' and '.join(secret)}, which you have set here. These lines leave "
            "out a secret: give it to the AI assistant's settings yourself"
        )
    return 0


def _way_out(connection: Mapping[str, Any]) -> Dict[str, str]:
    """The settings of this shell that a call to a web address goes by: a
    company's proxy, and the certificates it trusts. An AI assistant hands few
    settings on to the programs it starts."""
    from urllib.parse import urlsplit

    from vouch.servers.common import is_loopback_host

    url = connection.get("url")
    if url is None:
        return {}
    out: Dict[str, str] = {}
    here = is_loopback_host(urlsplit(url).hostname or "")  # reached without a proxy
    for name in () if here else ("https_proxy", "all_proxy", "no_proxy"):
        name = name if name in os.environ else name.upper()  # an empty small one counts too
        if os.environ.get(name) and (out or name.lower() != "no_proxy"):
            out[name] = os.environ[name]
    checked = urlsplit(url).scheme == "https" and connection.get("ca") is None
    for name in ("SSL_CERT_FILE", "SSL_CERT_DIR") if checked else ():
        if os.environ.get(name):
            out[name] = path_as_found(os.environ[name])
    return out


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


def _say_the_target(
    args: argparse.Namespace, seen: Any, settings: Mapping[str, str], secret: List[str]
) -> str:
    says = _plain(seen.target or seen.name)
    also = f", with the same {' and '.join(secret)}" if secret else ""
    asked = (
        "say which server this is, by the name its owner uses, so that nobody else can use what "
        "you sign: --target NAME"
    )
    if not says:  # a 2026-07-28 server need not give its name
        return f"{asked}. For example: {_command(args, 'NAME', settings)}"
    return (
        f"{asked}. This one calls itself {says!r}. If that is right{also}: "
        f"{_command(args, says, settings)}"
    )


def _tools(
    args: argparse.Namespace, seen: Any, held: Mapping[str, Mapping[str, Any]]
) -> Dict[str, Dict[str, Any]]:
    """What each tool's calls are signed for: what ``--resource`` says, now or
    when it was saved, else what the server says now, which the screen shows."""
    from vouch.servers.connect import accepted, published

    given = _templates(args)
    chosen = {tool: spec for tool, spec in held.items() if spec.get("yours")}
    out = {t["name"]: published(t) for t in seen.tools if isinstance(t.get("name"), str)}
    for tool in given:
        if tool not in out:
            raise ConnectError(f"--resource {_plain(tool)}=...: the server has no such tool")
    for tool, spec in {**chosen, **given}.items():
        if tool in out and spec:
            out[tool] = {**out[tool], "resource": spec["resource"], "yours": True}
    return {tool: accepted(spec) for tool, spec in out.items()}


def _words(spec: Mapping[str, Any]) -> str:
    text = _plain(spec["resource"]) if spec.get("resource") else "its arguments"
    if spec.get("amount"):
        text += f", and spends its {_plain(spec['amount'])}"
    for name, value in spec.get("defaults", {}).items():
        filled = json.dumps(value, ensure_ascii=False)
        text += f", with {_plain(name)} = {_plain(filled)} when a call leaves it out"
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
    for name in tools:  # all of them: what is signed is what the owner saw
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
    gone = [_plain(name) for name in before or {} if name not in tools]
    if gone:
        print(f"   No longer there: {', '.join(gone)}")


# -- for the AI assistant ----------------------------------------------------------------


def _serve(args: argparse.Namespace) -> int:
    from vouch._operator_grant import GRANT_ENV, OperatorGrantError, grant_at_start
    from vouch.autosign import (
        NO_IDENTITY_PROBLEM,
        identity_problem,
        reset_default_signer,
        resolve_signer,
    )
    from vouch.servers import connect

    connection, name = _which(args)
    connection = _with_options(connection, args)
    from_outside = {setting for setting in saved.SETTINGS if setting in os.environ}
    if from_outside & {"VOUCH_KEY", "VOUCH_DID"}:  # as saved.use_settings has it
        from_outside |= {"VOUCH_KEY", "VOUCH_DID"}
    grant = connection.get("settings", {}).get(GRANT_ENV)
    if grant is not None and os.environ.get(GRANT_ENV, grant) != grant:
        logging.getLogger("vouch.connect").warning(
            "The grant is the one this was started with (%s), not the saved one",
            _plain(os.environ[GRANT_ENV]),
        )
    saved.use_settings(connection)
    stamp = _stamp(args.policy)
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
    held, read_from = [connection], [stamp]
    halfway = [False]  # what is held was not taken over to the end

    def renew(by: Any) -> None:
        """Take over what the owner changed since, while the AI assistant runs:
        with ``vouch connect`` in a terminal, or in the policy file."""
        try:
            now, its_name = _which(args)
        except (ConnectError, OSError):  # taken out, or damaged: what was accepted counts
            now, its_name = {}, None
        now = _with_options(now, args) if its_name is not None else held[0]
        for part, what in (
            (saved.where, "is another server"),
            (_certificates, "has other certificate files"),
        ):
            if part(now) != part(connection):
                raise ConnectError(
                    f"{its_name} {what} now. Start this connection again in your AI assistant, so "
                    "that it uses the new one"
                )
        if now != held[0] or halfway[0]:
            held[0], halfway[0] = now, True
            settings = now.get("settings", {})
            for setting in set(saved.SETTINGS) - from_outside - {"VOUCH_DIR"}:
                if setting in settings:
                    os.environ[setting] = settings[setting]
                else:
                    os.environ.pop(setting, None)
            reset_default_signer()
            by.target = args.target or now["target"]
            by.tools = _with_templates(now, args)
            by.set_up = f"vouch connect {its_name}" if its_name else by.set_up
        if halfway[0] or _stamp() != read_from[0]:
            stamp = _stamp()
            by.policy = _policy(args)
            read_from[0], halfway[0] = stamp, False

    # The words of one that is not saved may hold a secret, and the model reads
    # what a refusal says.
    again = "the vouch connect command this AI assistant starts"
    if name is not None or ("url" in connection and "?" not in connection["url"]):
        again = f"vouch connect {name or shlex.quote(connection['url'])}"
    by = connect.CallSigner(
        target, _with_templates(connection, args), policy=policy, set_up=again, renew=renew
    )
    if connect.run(lambda: connect.serve(connection, by)):
        return 0
    print(
        "No MCP client is at the other end. Your AI assistant starts this command itself. To set "
        "the connection up from a script, add --save to it",
        file=sys.stderr,
    )
    return 1


def _certificates(connection: Mapping[str, Any]) -> Tuple[Any, ...]:
    return tuple(connection.get(part) for part in ("ca", "cert", "certKey"))


def _with_templates(connection: Mapping[str, Any], args: argparse.Namespace) -> Dict[str, Any]:
    tools = dict(connection.get("tools", {}))
    for tool, spec in _templates(args).items():
        tools[tool] = {**tools.get(tool, {}), **spec}  # here nothing after the = changes nothing
    return tools


__all__ = ["cmd_connect"]
