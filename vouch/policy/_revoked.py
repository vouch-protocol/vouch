"""The agents and grants a server has revoked for itself.

``vouch revoke`` writes them to ``vouch-revoked.json``, next to the server's
policy (or where ``checks.revokedList`` in the policy says). A guard reads the
file again for each call, so a change counts from the next call on.

What a usable list is, and what it refuses, is decided in the Rust core
(core/vouch-core/src/revoked_list.rs), the same for every SDK. This module
finds the file, reads it and changes it.

No list means nothing is revoked, until there has been one: once the policy
names it, or this program has read it, a list that is gone refuses every call.
A list that cannot be read, or is damaged, does the same.
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import re
import shlex
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterator, List, Optional, Set, Tuple

from vouch.exceptions import PolicyError
from vouch.policy import Policy, _textedit
from vouch.policy._file import (
    MAX_POLICY_BYTES,
    parse_policy_text,
    read_own_file,
    read_policy_bytes,
)

logger = logging.getLogger("vouch.policy")

#: The list's name when the policy does not say.
DEFAULT_NAME = "vouch-revoked.json"

_KIND = "revoked list"
_YAML = (".yaml", ".yml")

#: The lists this process has read, and the policies they were read for. One
#: that is gone afterwards is refused, also by something that looks for it anew
#: at each call, and also when a link now leads to another folder.
_SEEN: Set[str] = set()

#: What the log was last told about a list.
_TOLD: Dict[str, Optional[str]] = {}

_MOUNTS = "/proc/self/mountinfo"


class RevokedList:
    """The revoked list of one policy, read again on every use."""

    def __init__(self, policy_file: Optional[str], named: Optional[str] = None) -> None:
        self._policy_file = None if policy_file is None else os.path.abspath(policy_file)
        self._named = named
        self._folder = os.getcwd()

    @classmethod
    def of(cls, policy: Policy) -> Optional["RevokedList"]:
        """The list of ``policy``: None for one that was built in code and
        names no list, which has no folder to look in."""
        file = policy.file or (None if policy.source.startswith("<") else policy.source)
        named = policy.checks.revoked_list
        return None if file is None and named is None else cls(file, named)

    @property
    def path(self) -> str:
        """Where the list is. The policy's folder is the one of the file a
        link leads to, so the command and the server always mean one place."""
        folder = self._folder
        if self._policy_file is not None:
            folder = os.path.dirname(os.path.realpath(self._policy_file))
        return os.path.join(folder, self._named or DEFAULT_NAME)

    def read(self) -> Optional[str]:
        """The list's text, or None when there has never been one.

        Raises:
          PolicyError: it is gone, or cannot be read.
        """
        path = self.path
        try:
            raw = read_own_file(path, _KIND)
        except FileNotFoundError:
            if self._named is None and not os.path.lexists(path):
                if path not in _SEEN and self._policy_file not in _SEEN:
                    return None
            raise RevokedListGone(path) from None
        _SEEN.update((path, self._policy_file or path))
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            raise PolicyError(f"{path}: the revoked list is not UTF-8 text") from None

    def text(self) -> Optional[str]:
        """:meth:`read` for a call: text that is no list, which refuses the
        call, when the list cannot be read. The log says why, once."""
        try:
            text, problem = self.read(), None
        except PolicyError as e:
            text, problem = "", str(e)
        path = self.path
        if problem != _TOLD.get(path):
            _TOLD[path] = problem
            if problem is not None:
                logger.error("%s", problem)
        return text

    def at_start(self) -> int:
        """How many agents and grants the list names, for a server that
        starts. The log says when ``vouch revoke`` would not reach it.

        Raises:
          PolicyError: the list is gone, cannot be read, or is damaged.
        """
        count = len(self.entries())
        alone = self.mounted_alone()
        if alone is not None:
            logger.warning(
                "Vouch Protocol: %s is mounted by itself, so this server does not see what "
                "`vouch revoke` changes outside this container. Mount the folder it is in: "
                '-v "$PWD:/policy:ro" -e VOUCH_POLICY=/policy/vouch-policy.json',
                alone,
            )
        return count

    def mounted_alone(self) -> Optional[str]:
        """The policy or its list when a container has only that file and not
        its folder. A new version of such a file never arrives."""
        try:
            with open(_MOUNTS, encoding="utf-8", errors="surrogateescape") as f:
                mounts = {_unescaped(line.split(" ")[4]) for line in f if line.count(" ") > 4}
        except OSError:  # not Linux
            return None
        beside = self._named is None or not os.path.isabs(self._named)
        files = [self._policy_file] if beside and self._policy_file is not None else []
        found = (os.path.realpath(file) for file in [*files, self.path])
        return next((file for file in found if file in mounts), None)

    def entries(self) -> List[Dict[str, str]]:
        """What the list holds, checked.

        Raises:
          PolicyError: it is gone, cannot be read, or is damaged.
        """
        text = self.read()
        return [] if text is None else _entries(text, self.path)


class RevokedListGone(PolicyError):
    """There is no list where there has been one, or where the policy says."""

    def __init__(self, path: str) -> None:
        self.path = path
        super().__init__(
            f"{path}: the revoked list is not there, so every call is refused. Put the file "
            "back. If there never was one, start it: vouch revoke --new-list"
        )


def _unescaped(mount: str) -> str:
    """A folder as mountinfo writes it (``\\040`` is a space)."""
    return re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), mount)


def _entries(text: str, path: str) -> List[Dict[str, str]]:
    from vouch.delegation.grants import _rule

    try:
        return _rule("readRevokedList", text=text)
    except ValueError as e:
        raise PolicyError(f"{path}: the revoked list cannot be used: {e}") from None


def words(reason: Optional[str], entry: Optional[str]) -> Optional[str]:
    """A refusal of the core for a person, or None when it is about something
    else. ``entry`` is what the list names."""
    named = "" if not entry else f" ({entry})"
    return {
        "revoked_here:agent": f"this server revoked the agent, or one above it{named}",
        "revoked_here:grant": f"this server revoked the grant{named}",
        "revoked_list_unavailable": "this server's revoked list cannot be used",
    }.get(reason or "")


def refused_by(text: Optional[str], *credentials: Any) -> Optional[Tuple[str, str]]:
    """``(reason, entry)`` for the first of ``credentials`` a list refuses."""
    if text is None:
        return None
    from vouch.delegation.grants import _rule

    try:
        found = _rule("revokedMatch", text=text, credentials=list(credentials))
    except ValueError as e:
        return "revoked_list_unavailable", str(e)
    return None if found is None else (found[0], found[1])


def joined(one: Optional[str], other: Optional[str]) -> Optional[str]:
    """One list that refuses what either refuses. A text that is no list stays
    what it is, so it refuses everything."""
    if one is None or other is None:
        return other if one is None else one
    held: List[Dict[str, str]] = []
    for text in (one, other):
        try:
            held += _entries(text, "")
        except PolicyError:
            return text
    # What decides, once, and no more: the two together must fit in one list.
    short = (json.dumps({n: e[n] for n in ("did", "grant") if n in e}) for e in held)
    return '{"version": 1, "revoked": [' + ",".join(dict.fromkeys(short)) + "]}"


# -- changing it ------------------------------------------------------------------


@dataclass(frozen=True)
class Revocation:
    """What a change came to.

    Attributes:
      path: the list.
      changed: the list now differs.
      names_it: the policy says where the list is.
      by_hand: why the policy could not be made to say so, when it does not.
    """

    path: str
    changed: bool
    names_it: bool = True
    by_hand: Optional[str] = None


def change(
    policy_file: str, entry: Optional[Dict[str, str]], *, undo: bool = False, new: bool = False
) -> Revocation:
    """Put ``entry`` (a ``did`` or a ``grant``) on the list of the policy in
    ``policy_file``, or take it off again. With ``new`` the list is made, also
    where the policy says there is one; without an ``entry`` it holds nothing.

    Raises:
      PolicyError: the policy or the list does not load, or belongs to another
        user, or a ``new`` list is there already. All is left as it was.
      OSError: a file could not be written. It is left as it was.
    """
    from vouch.policy._edit import one_at_a_time, replace_text

    with one_at_a_time(policy_file):
        document, text = _policy_document(policy_file)
        named = (document.get("checks") or {}).get("revokedList")
        held = RevokedList(policy_file, named)
        alone = held.mounted_alone()
        if alone is not None:
            raise PolicyError(
                f"{alone} is mounted here by itself, so a change would be lost with this "
                "container. Run vouch revoke where that file comes from, and mount its whole "
                "folder into the container"
            )
        with _also_locked(held.path, policy_file):
            if new and os.path.lexists(held.path):
                raise PolicyError(f"there is a revoked list already: {held.path}")
            before = [] if new else held.entries()
            after = [old for old in before if entry is None or not _same(old, entry)]
            if entry is None:
                changed = new
            elif undo:
                changed = len(after) != len(before)
            else:
                changed = len(after) == len(before)
                after.append(entry)
            if changed:
                replace_text(held.path, _list_text(after), like=policy_file)
        if named is not None or (undo and not before):
            return Revocation(held.path, changed)
        # From now on the policy says there is a list, so one that is deleted
        # refuses calls and never quietly lets them in.
        try:
            _name_it(policy_file, document, text)
        except (PolicyError, OSError) as e:
            return Revocation(held.path, changed, False, str(e))
        return Revocation(held.path, changed)


def _policy_document(file: str) -> Tuple[Dict[str, Any], str]:
    raw = read_policy_bytes(file)
    document, problems = parse_policy_text(raw, file, yaml=file.lower().endswith(_YAML))
    Policy.from_dict(document, source=file, env={}, _problems=problems)
    return document, raw.decode("utf-8")


def _name_it(file: str, document: Dict[str, Any], text: str) -> None:
    from vouch.policy._edit import _new_text, replace_text

    document["checks"] = {**(document.get("checks") or {}), "revokedList": DEFAULT_NAME}
    Policy.from_dict(document, source=file, env={})
    yaml = file.lower().endswith(_YAML)
    propose = _textedit.yaml_with_check if yaml else _textedit.json_with_check
    by_hand = f'Add revokedList: "{DEFAULT_NAME}" under "checks" yourself'
    proposals = propose(text, "revokedList", DEFAULT_NAME)
    replace_text(file, _new_text(file, text, document, proposals, yaml, by_hand))


@contextlib.contextmanager
def _also_locked(path: str, policy_file: str) -> Iterator[None]:
    """Hold the list's folder too, when it is not the policy's (which is held)."""
    from vouch.policy._edit import one_at_a_time

    folder = os.path.dirname(os.path.realpath(path))
    if folder == os.path.dirname(os.path.realpath(policy_file)):
        yield
        return
    if not os.path.isdir(folder):
        raise PolicyError(
            f"checks.revokedList names a folder that is not there: {folder}. To make it: "
            f"mkdir -p {shlex.quote(folder)}"
        )
    with one_at_a_time(path):
        yield


def _same(old: Dict[str, str], new: Dict[str, str]) -> bool:
    """True when two entries name the same grant, or the same agent (however
    its DID is written)."""
    if "grant" in new:
        return old.get("grant") == new["grant"]
    if "did" not in old:
        return False
    found = refused_by(json.dumps({"version": 1, "revoked": [old]}), {"issuer": new["did"]})
    return found is not None and found[0] == "revoked_here:agent"


def _list_text(entries: List[Dict[str, str]]) -> str:
    text = _as_text(entries)
    if len(text.encode("utf-8")) > MAX_POLICY_BYTES:
        # Room for new ones: a grant that ended has nothing left to stop.
        text = _as_text([entry for entry in entries if not _ended(entry)])
        if len(text.encode("utf-8")) > MAX_POLICY_BYTES:
            raise PolicyError(
                "the revoked list is full (1 MiB). Revoke the agent, or the DID that gave the "
                "grants, in place of its single grants"
            )
    return text


def _as_text(entries: List[Dict[str, str]]) -> str:
    """One entry on a line, so that people can read and compare it."""
    lines = ",\n".join(f"    {json.dumps(entry, ensure_ascii=False)}" for entry in entries)
    return '{\n  "version": 1,\n  "revoked": [' + (f"\n{lines}\n  " if lines else "") + "]\n}\n"


def _ended(entry: Dict[str, str]) -> bool:
    from vouch import timefmt

    until = entry.get("until")
    if until is None:
        return False
    return timefmt.parse_protocol_time(until) < datetime.now(timezone.utc) - timedelta(days=1)


__all__ = [
    "DEFAULT_NAME",
    "Revocation",
    "RevokedList",
    "RevokedListGone",
    "change",
    "refused_by",
    "words",
]
