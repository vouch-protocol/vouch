"""The protected servers this machine's agent is connected to: one file for
each, in ``$VOUCH_DIR/connections``, which ``vouch connect`` writes.

A file holds what the owner saw and accepted when the connection was set up:
where the server is, the target to sign for, and what each tool's calls are
signed for. From then on that is what counts, whatever the server says later.
It is read under the policy file's rules: only its owner may change it.
"""

from __future__ import annotations

import json
import os
import re
from typing import Any, Dict, List, Mapping, Optional, Tuple

from vouch.exceptions import PolicyError

#: The settings a saved connection may hold. None of them is a secret.
SETTINGS = ("VOUCH_DIR", "VOUCH_KEY", "VOUCH_DID", "VOUCH_GRANT", "VOUCH_POLICY")

_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")
_TEXTS = ("url", "cwd", "cert", "certKey", "ca")
_SERVER = ("url", "command", "cwd")


class ConnectError(Exception):
    """The connection cannot be used, in words for the owner. ``help`` says
    what to do next, in one or two plain sentences from the help table."""

    @property
    def help(self) -> Optional[str]:
        """What to do next. Fixed text, found from the message."""
        from vouch._help import help_for_group, help_for_message

        found = help_for_message(str(self))
        return found if found != help_for_group("unexpected-error") else help_for_group("connect")


def folder() -> str:
    from vouch.policy._file import vouch_dir

    return os.path.join(vouch_dir(), "connections")


def file_of(name: str) -> str:
    return os.path.join(folder(), f"{name}.json")


def is_name(text: str) -> bool:
    return _NAME.fullmatch(text) is not None


def server_url(text: str) -> str:
    """``text`` as the address of a server.

    Raises:
      ConnectError: it is not one a call may be sent to.
    """
    from urllib.parse import urlsplit

    from vouch.servers.common import is_loopback_host

    try:
        parts = urlsplit(text)
        host, _port = parts.hostname, parts.port
    except ValueError:
        parts, host = None, None
    if parts is None or not host or not text.isascii() or not text.isprintable() or " " in text:
        raise ConnectError("that is not a web address, such as https://tools.example.org/mcp")
    if parts.username is not None or parts.password is not None:
        raise ConnectError("a web address with a user name or a password in it is not used")
    if parts.scheme != "https" and not (parts.scheme == "http" and is_loopback_host(host)):
        raise ConnectError(
            "the address must start with https:// (http:// is for this computer only), so nobody "
            "on the way can read a call or change it"
        )
    return text


def shown_address(url: str) -> str:
    """An address for the screen and for a log: a key can stand after a ``?``,
    and a password before an ``@``."""
    # A user name and password end at the last @ before the path, even where a
    # # or a ? stands in them.
    address, asks, _query = re.sub(r"//[^/]*@", "//...@", url).partition("#")[0].partition("?")
    return address + (asks and "?...")


def _problem(document: Any) -> Optional[str]:
    if not isinstance(document, dict) or document.get("version") != 1:
        return "no version 1"
    if (document.get("url") is None) == (document.get("command") is None):
        return "it needs url or command"
    for name in _TEXTS:
        if document.get(name) is not None and not isinstance(document[name], str):
            return name
    if document.get("url") is not None:
        try:
            server_url(document["url"])
        except ConnectError as e:
            return str(e)
    else:
        command = document["command"]
        words = isinstance(command, list) and all(isinstance(word, str) for word in command)
        if not words or not command or not command[0]:
            return "command"
    if not isinstance(document.get("target"), str) or not document["target"]:
        return "target"
    settings = document.get("settings", {})
    if not isinstance(settings, dict) or not all(
        name in SETTINGS and isinstance(value, str) for name, value in settings.items()
    ):
        return "settings"
    tools = document.get("tools", {})
    if not isinstance(tools, dict) or not all(isinstance(spec, dict) for spec in tools.values()):
        return "tools"
    for spec in tools.values():
        if not all(isinstance(spec.get(n, ""), str) for n in ("resource", "amount")):
            return "tools"
        if not isinstance(spec.get("defaults", {}), dict):
            return "tools"
        if spec.get("yours", True) is not True:
            return "tools"
    return None


def read(name: str) -> Dict[str, Any]:
    """The saved connection ``name``.

    Raises:
      FileNotFoundError: none has this name.
      ConnectError: its file cannot be used.
    """
    from vouch.policy._file import read_own_file

    if not is_name(name):
        raise FileNotFoundError(name)
    file = file_of(name)
    try:
        document = json.loads(read_own_file(file, "saved connection").decode("utf-8"))
    except PolicyError as e:
        raise ConnectError(str(e)) from None
    except (ValueError, RecursionError):
        raise ConnectError(f"{file} is not JSON. Delete it, and connect to the server again")
    problem = _problem(document)
    if problem is not None:
        raise ConnectError(
            f"{file} cannot be used ({problem}). Delete it, and connect to the server again"
        )
    return document


def saved() -> List[Tuple[str, Optional[Dict[str, Any]], str]]:
    """Every saved connection: ``(name, the connection, "")``, or ``(name,
    None, why not)`` for one that cannot be used."""
    try:
        files = sorted(os.listdir(folder()), key=lambda file: os.path.splitext(file)[0])
    except FileNotFoundError:
        return []
    except OSError as e:
        raise ConnectError(f"{folder()} cannot be read: {e.strerror or e}") from None
    out: List[Tuple[str, Optional[Dict[str, Any]], str]] = []
    for file in files:
        name, extension = os.path.splitext(file)
        if extension != ".json" or not is_name(name):
            continue
        try:
            out.append((name, read(name), ""))
        except (OSError, ConnectError) as e:
            out.append((name, None, str(e)))
    return out


def where(connection: Mapping[str, Any]) -> Tuple[Any, ...]:
    """What makes it the same server, or another one."""
    return tuple(connection.get(part) for part in _SERVER)


def name_of(server: Mapping[str, Any]) -> Optional[str]:
    """The name ``server`` (its url, or its command and folder) is saved under."""
    for name, held, _why in saved():
        if held is not None and where(held) == where(server):
            return name
    return None


def save(connection: Mapping[str, Any], name: Optional[str] = None) -> str:
    """Save ``connection`` and return its name: ``name``, else the one this
    server has already, else one made from its target.

    Raises:
      ConnectError: another server has that name, or the file cannot be written.
    """
    from vouch.policy._edit import in_turns

    try:
        return in_turns(lambda: _save(connection, name))
    except PolicyError as e:
        raise ConnectError(str(e)) from None
    except OSError as e:
        raise ConnectError(f"cannot write in {folder()}: {e.strerror or e}") from None


def _save(connection: Mapping[str, Any], name: Optional[str]) -> str:
    from vouch.policy._edit import clear_new_files, one_at_a_time, replace_text

    os.makedirs(folder(), mode=0o700, exist_ok=True)
    with one_at_a_time(file_of("any")):
        # Any of them may be read, to find the server or a free name.
        for entry in os.listdir(folder()):
            other, ending, _ = entry.partition(".json.")
            if ending and is_name(other):
                clear_new_files(file_of(other))
        if name is None:
            name = name_of(connection) or _free_name(connection["target"])
        elif not is_name(name):
            raise ConnectError("a name has letters, digits, - and _ only, 64 at the most")
        elif os.path.lexists(file_of(name)) and where(_held(name)) != where(connection):
            raise ConnectError(
                f"{name} is another server already. Give this one another --name, or delete "
                f"{file_of(name)} first"
            )
        text = json.dumps({"version": 1, **connection}, indent=2, ensure_ascii=False) + "\n"
        replace_text(file_of(name), text, private=True)
    return name


def _held(name: str) -> Dict[str, Any]:
    try:
        return read(name)
    except (OSError, ConnectError):
        return {}


def _free_name(target: str) -> str:
    """A name for a server with this target that none has yet: letters,
    digits, ``-`` and ``_``, as the AI assistants take them."""
    plain = re.sub(r"[^A-Za-z0-9_-]+", "-", target).strip("-_")[:40].strip("-_") or "server"
    name, number = plain, 1
    while os.path.lexists(file_of(name)):
        number += 1
        name = f"{plain}-{number}"
    return name


def use_settings(connection: Mapping[str, Any], env: Optional[Any] = None) -> None:
    """Put the saved settings in the environment. One that is set already
    stays, and a key or a DID that is set there replaces the saved identity."""
    env = os.environ if env is None else env
    settings = dict(connection.get("settings", {}))
    if "VOUCH_KEY" in env or "VOUCH_DID" in env:
        settings.pop("VOUCH_KEY", None)
        settings.pop("VOUCH_DID", None)
    for name, value in settings.items():
        env.setdefault(name, value)


__all__ = [
    "ConnectError",
    "SETTINGS",
    "file_of",
    "folder",
    "is_name",
    "name_of",
    "read",
    "save",
    "saved",
    "server_url",
    "use_settings",
    "where",
]
