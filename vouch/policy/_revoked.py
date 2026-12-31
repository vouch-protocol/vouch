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

from vouch._paths import path_as_found, path_as_written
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

#: The text of each list that was last found good, so it is not checked again.
_GOOD: Dict[str, str] = {}

_MOUNTS = "/proc/self/mountinfo"


class RevokedList:
    """The revoked list of one policy, read again on every use."""

    def __init__(self, policy_file: Optional[str], named: Optional[str] = None) -> None:
        whole = None if policy_file is None else path_as_written(policy_file)
        self._policy_file = whole
        # The names this policy is remembered by, however its path is written.
        # One is its path from the root as written, with any ``..`` kept: it
        # stays the same when a link in it is pointed elsewhere. The other takes
        # a ``..`` after a link as the system takes it, so two different files
        # never share a name. Neither is opened.
        self._known_as: Tuple[str, ...] = () if whole is None else (whole, path_as_found(whole))
        self._named = named
        # Only asked for when it is needed: it may be gone.
        alone = policy_file is None and not os.path.isabs(named or "")
        self._folder = os.getcwd() if alone else ""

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
                if path not in _SEEN and not _SEEN.intersection(self._known_as):
                    return None
            raise RevokedListGone(path) from None
        _SEEN.update((path,) + self._known_as)
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError:
            raise PolicyError(f"{path}: the revoked list is not UTF-8 text") from None

    def text(self) -> Optional[str]:
        """:meth:`read` for a call: ``""``, which refuses the call, when the
        list cannot be read or is damaged. The log says why, once."""
        path = self.path
        try:
            text, problem = self.read(), None
            if text is not None and text != _GOOD.get(path):
                _entries(text, path)
                _GOOD[path] = text
        except PolicyError as e:
            text, problem = "", str(e)
        if problem != _TOLD.get(path):
            _TOLD[path] = problem
            if problem is not None:
                logger.error("%s", problem)
        return text

    @property
    def problem(self) -> Optional[str]:
        """What :meth:`text` last found wrong with the list."""
        return _TOLD.get(self.path)

    def at_start(self) -> int:
        """How many agents and grants the list names, for a server that
        starts. The log says when ``vouch revoke`` would not reach it.

        Raises:
          PolicyError: the list is gone, cannot be read, or is damaged.
        """
        alone = self.mounted_alone()
        if alone is not None:
            logger.warning(
                "Vouch Protocol: %s is mounted by itself, so this server does not see what "
                "`vouch revoke` changes outside this container. Mount the folder it is in: "
                '-v "$PWD:/policy:ro" -e VOUCH_POLICY=/policy/vouch-policy.json',
                alone,
            )
        entries = self.entries()
        other = self.beside()
        if other is not None:
            try:
                missed = len(_not_among(entries, other.entries()))
            except PolicyError as e:
                missed = 0
                logger.warning("Vouch Protocol: the policy names another list, but: %s", e)
            if missed:
                logger.warning("Vouch Protocol: %s", still_there(other.path, missed, self.path))
        return len(entries)

    def beside(self) -> Optional["RevokedList"]:
        """The list next to the policy, when there is one and the policy names
        another, which is then the only one that counts."""
        if self._named is None or self._policy_file is None:
            return None
        other = RevokedList(self._policy_file)
        if not os.path.isfile(other.path):
            return None
        same = os.path.realpath(other.path) == os.path.realpath(self.path)
        return None if same else other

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


def still_there(path: str, missed: int, named: str, more: str = "") -> str:
    """What to say of a list that lies next to the policy and does not count.
    ``more`` goes to the end of its commands."""
    who = "one agent or grant" if missed == 1 else f"{missed} agents or grants"
    return (
        f"{path} stops {who} that this server lets in, because the policy names another list "
        f"({named}). To stop them here too: vouch revoke --new-list{more}. To let one in for "
        f"good: vouch revoke --undo DID{more}"
    )


def _not_among(ours: List[Dict[str, str]], others: List[Dict[str, str]]) -> List[Dict[str, str]]:
    known = {entry.get("did") or entry.get("grant") for entry in ours}
    return [entry for entry in others if (entry.get("did") or entry.get("grant")) not in known]


class RevokedListGone(PolicyError):
    """There is no list where there has been one, or where the policy says."""

    def __init__(self, path: str) -> None:
        self.path = path
        super().__init__(
            f"{path}: the revoked list is not there, so every call is refused. Put the file "
            "back. In a container, mount the folder it is in, at the same path. If there never "
            "was one, start it: vouch revoke --new-list"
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
        "malformed_credential": "the credential is malformed",
    }.get(reason or "")


def refused_by(text: Optional[str], *credentials: Any) -> Optional[Tuple[str, str]]:
    """``(reason, entry)`` for the first of ``credentials`` a list refuses."""
    if text is None:
        return None
    from vouch.delegation.grants import _rule

    try:
        found = _rule("revokedMatch", text=text, credentials=list(credentials))
    except ValueError as e:
        try:
            _rule("readRevokedList", text=text)
        except ValueError:
            return "revoked_list_unavailable", str(e)
        return "malformed_credential", ""  # no fault of the list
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
      by_hand: why the policy could not be made to say where the list is,
        when it does not.
      taken: how many entries came over from each other list.
      missed: how many the list next to the policy has that this one, which
        the policy names in its place, has not, and that list.
      also: the list next to the policy, when the entry was taken off there
        too.
      was: the list the policy meant before.
      moved: the policy was changed to say where the list is.
      stops: how many entries the list held that this server let in before.
      first: there was no list, and the policy does not name one, so nobody
        can tell whether there has been one.
    """

    path: str
    changed: bool
    by_hand: Optional[str] = None
    taken: Tuple[Tuple[int, str], ...] = ()
    missed: Tuple[int, str] = (0, "")
    also: Optional[str] = None
    was: str = ""
    moved: bool = False
    stops: int = 0
    first: bool = False


def change(
    policy_file: Optional[str],
    entry: Optional[Dict[str, str]],
    *,
    undo: bool = False,
    new: bool = False,
    named: Optional[str] = None,
) -> Revocation:
    """Put ``entry`` (a ``did`` or a ``grant``) on the list of the policy in
    ``policy_file``, or take it off again. With ``new`` the list is made where
    the policy says there is one and there is none, and what a list next to
    the policy still holds comes over. What is taken off goes from both.

    With no ``policy_file``, ``named`` is the list of a policy built in code
    (from the working folder when it is not a full path): there is no policy
    file to read or change.

    Raises:
      PolicyError: the policy or the list does not load, or belongs to another
        user, or its folder may be changed by other users. All is left as it
        was.
      OSError: a file could not be written. It is left as it was.
    """
    from vouch.policy._edit import in_turns

    return in_turns(lambda: _change(policy_file, entry, undo, new, named))


def _change(
    policy_file: Optional[str],
    entry: Optional[Dict[str, str]],
    undo: bool,
    new: bool,
    named: Optional[str],
) -> Revocation:
    from vouch.policy._edit import clear_new_files, one_at_a_time, replace_text

    if policy_file is None:
        held = RevokedList(None, named)
        with one_at_a_time(held.path):
            _refuse_open_folder(held.path)
            before = held.entries()
            after = [old for old in before if entry is None or not _same(old, entry)]
            changed = len(after) != len(before)
            if entry is not None and not undo:
                changed = not changed
                after.append(entry)
            if changed:
                replace_text(held.path, _list_text(after))
            return Revocation(held.path, changed, was=held.path)
    with one_at_a_time(policy_file):
        document, text = _policy_document(policy_file)
        named = (document.get("checks") or {}).get("revokedList")
        held = RevokedList(policy_file, named)
        _refuse_mounted_alone(held)
        other = held.beside()
        if other is not None:
            clear_new_files(other.path)
        also = None
        with _also_locked(held.path, policy_file, new):
            _refuse_open_folder(held.path)
            first = named is None and not _is_there(held.path)
            fresh = new and not os.path.exists(held.path)
            before = [] if fresh and not _leads_nowhere(held.path) else held.entries()
            theirs: List[Dict[str, str]] = []
            if other is not None:
                theirs = other.entries() if new else _seen(other)
            taken = _not_among(before, theirs) if new else []
            after = [old for old in before + taken if entry is None or not _same(old, entry)]
            changed = len(after) != len(before) + len(taken)
            if entry is not None and not undo:
                changed = not changed
                after.append(entry)
            if changed or fresh or taken:
                replace_text(held.path, _list_text(after), like=policy_file)
            if other is not None and undo and entry is not None:
                # Else the next start would call it one that is let in by mistake.
                left = [old for old in theirs if not _same(old, entry)]
                if len(left) != len(theirs):
                    # The one that counts is done. This one, if it cannot be
                    # written, is named below as one that still stops the agent.
                    with contextlib.suppress(OSError, PolicyError):
                        replace_text(other.path, _list_text(left), like=policy_file)
                        theirs, also = left, other.path
        by_hand = None
        if named is None and not (undo and not before):
            # From now on the policy says there is a list, so one that is
            # deleted refuses calls and never quietly lets them in.
            by_hand = _named_by_hand(policy_file, document, text, DEFAULT_NAME)
        return Revocation(
            held.path,
            changed or fresh,
            by_hand,
            taken=((len(taken), other.path),) if taken and other is not None else (),
            missed=(0, "") if other is None else (len(_not_among(after, theirs)), other.path),
            also=also,
            was=held.path,
            first=first,
        )


def list_file(to: str) -> str:
    """The list that somebody means by ``to``: a file, or the folder for it."""
    given = os.path.expanduser(to)
    path = path_as_found(given)
    if os.pardir in path.split(os.sep):  # by way of a folder that is not there
        path = os.path.realpath(path)
    try:
        path.encode("utf-8")
    except UnicodeEncodeError:
        raise PolicyError("the name of that list is not text that a policy can hold") from None
    if given.endswith(("/", os.sep)) or os.path.isdir(path):
        path = os.path.join(path, DEFAULT_NAME)
    return path


def use_list(policy_file: str, to: str, *, new: bool = False) -> Revocation:
    """Have the policy in ``policy_file`` use the list at ``to`` (a file, or
    the folder for it), for example one that several servers share. What this
    server's list holds comes over. A list that is not there is made with
    ``new`` only. It may be one that went missing, and servers that share it
    refuse calls until it is back: an empty one would let in everybody it
    stopped.

    Raises:
      RevokedListGone: that list is not there, or the one this server uses is
        gone.
      PolicyError: the policy or a list does not load, or belongs to another
        user. All is left as it was.
      OSError: a file could not be written. It is left as it was.
    """
    from vouch.policy._edit import in_turns

    return in_turns(lambda: _use_list(policy_file, list_file(to), new))


def _use_list(policy_file: str, to: str, new: bool) -> Revocation:
    from vouch.policy._edit import clear_new_files, one_at_a_time, replace_text

    with one_at_a_time(policy_file):
        document, text = _policy_document(policy_file)
        named = (document.get("checks") or {}).get("revokedList")
        held, wanted = RevokedList(policy_file, named), RevokedList(policy_file, to)
        _refuse_mounted_alone(held)
        same = os.path.realpath(held.path) == os.path.realpath(to)
        # A change to the list that is left must be in it, or not be made.
        with _also_locked(held.path, policy_file, gone_ok=True):
            # An empty one in place of one that is gone lets everybody in.
            ours = [] if new and same and not _is_there(to) else held.entries()
        sources = [(ours, held.path)]
        beside = wanted.beside()
        if beside is not None:
            clear_new_files(beside.path)
        if beside is not None and not same and beside.path != held.path:
            sources.append((_not_among(ours, beside.entries()), beside.path))
        with _also_locked(to, policy_file, new):
            fresh = not _is_there(to)
            if fresh and not new:
                raise RevokedListGone(to)
            before = [] if fresh else wanted.entries()
            come = [(_not_among(before, theirs), path) for theirs, path in sources]
            after = before + [entry for entries, _ in come for entry in entries]
            if fresh or len(after) != len(before):
                replace_text(to, _list_text(after), like=policy_file)
        name = _as_the_policy_says(policy_file, to)
        by_hand = None if named == name else _named_by_hand(policy_file, document, text, name)
        there = [] if beside is None or not same else _not_among(after, _seen(beside))
        return Revocation(
            to,
            fresh,
            by_hand,
            taken=tuple((len(entries), path) for entries, path in come if entries),
            missed=(len(there), "" if beside is None else beside.path),
            was=held.path,
            moved=named != name and by_hand is None,
            stops=0 if same else len(_not_among(ours, before)),
        )


def _as_the_policy_says(policy_file: str, path: str) -> str:
    """How the policy names the list at ``path``: from its own folder when it
    is in there, or in a folder that a link in there leads to. So the folder
    can be moved, mounted elsewhere, or be another one for each release."""
    folder = _folder_of(policy_file)
    above, _, _ = path.rpartition(os.sep)
    while above:
        if os.path.realpath(above) == folder:
            return os.path.relpath(path, above)
        above, _, _ = above.rpartition(os.sep)
    real = os.path.join(os.path.realpath(os.path.dirname(path)), os.path.basename(path))
    return os.path.relpath(real, folder) if _within(os.path.dirname(real), folder) else path


def folders_to_mount(policy_file: str, named: str) -> List[str]:
    """The folders a container needs, each at the path it has here, to read
    the list that the policy calls ``named``: the list's own and, where a link
    next to the policy leads to it, the policy's."""
    if os.path.isabs(named):
        return [os.path.dirname(named)]
    own = _folder_of(policy_file)
    at, parts = own, os.path.dirname(named).split(os.sep)
    for place, part in enumerate(parts, 1):
        at = path_as_found(os.path.join(at, part))
        while os.path.islink(at):
            at = path_as_found(os.path.join(os.path.dirname(at), os.readlink(at)))
            if not os.path.join(at, "").startswith(os.path.join(own, "")):
                return [os.path.join(at, *parts[place:]), own]
    return [at, own]


def _is_there(path: str) -> bool:
    """:func:`os.path.lexists`, but a folder that this user may not look into
    is an error. What is in there is not known, so it is not called gone."""
    try:
        os.lstat(path)
    except (FileNotFoundError, NotADirectoryError):
        return False
    return True


def _folder_of(policy_file: str) -> str:
    return os.path.dirname(os.path.realpath(policy_file))


def _within(folder: str, outer: str) -> bool:
    return os.path.join(os.path.realpath(folder), "").startswith(os.path.join(outer, ""))


def _refuse_mounted_alone(held: RevokedList) -> None:
    alone = held.mounted_alone()
    if alone is not None:
        raise PolicyError(
            f"{alone} is mounted here by itself, so a change would be lost with this container. "
            "Run vouch revoke where that file comes from, and mount its whole folder into the "
            "container"
        )


def _leads_nowhere(path: str) -> bool:
    if not os.path.islink(path):
        return False
    raise PolicyError(f"{path} is a link that leads nowhere. Put back the file it leads to")


def _refuse_open_folder(path: str) -> None:
    """Refuse a list in a folder other users may change: they could put a
    list of their own in its place."""
    if os.name != "posix":
        return
    from vouch.policy._file import _others_can_write

    folder = os.path.dirname(os.path.realpath(path)) or "."
    try:
        info = os.stat(folder)
    except OSError:
        return  # what follows says so
    if _others_can_write(info):
        raise PolicyError(
            f"{folder}: other users can change files in this folder, so the revoked list in "
            f"it cannot be trusted. To fix it, run: chmod go-w {shlex.quote(folder)}"
        )


def _seen(other: RevokedList) -> List[Dict[str, str]]:
    """What a list that does not count holds, for a note. Nothing when it
    cannot be read."""
    try:
        return other.entries()
    except PolicyError:
        return []


def _policy_document(file: str) -> Tuple[Dict[str, Any], str]:
    raw = read_policy_bytes(file)
    document, problems = parse_policy_text(raw, file, yaml=file.lower().endswith(_YAML))
    Policy.from_dict(document, source=file, env={}, _problems=problems)
    return document, raw.decode("utf-8")


def _named_by_hand(file: str, document: Dict[str, Any], text: str, name: str) -> Optional[str]:
    """Have the policy name its list. Returns why it could not be done, and
    what to do by hand."""
    from vouch.policy._edit import _new_text, replace_text

    try:
        document["checks"] = {**(document.get("checks") or {}), "revokedList": name}
        Policy.from_dict(document, source=file, env={})
        yaml = file.lower().endswith(_YAML)
        propose = _textedit.yaml_with_check if yaml else _textedit.json_with_check
        by_hand = f'Write revokedList: "{name}" under "checks" yourself'
        proposals = propose(text, "revokedList", name)
        replace_text(file, _new_text(file, text, document, proposals, yaml, by_hand))
    except PolicyError as e:
        return str(e)
    except OSError as e:
        return f"cannot change {file}: {e.strerror or e}"
    return None


@contextlib.contextmanager
def _also_locked(
    path: str, policy_file: str, make: bool = False, *, gone_ok: bool = False
) -> Iterator[None]:
    """Hold the list's folder too, when it is not the policy's (which is held),
    before the list is read. With ``make`` a folder that is not there is made,
    and with ``gone_ok`` it is left so."""
    from vouch.policy._edit import clear_new_files, one_at_a_time

    folder = os.path.dirname(os.path.realpath(path))
    if folder == _folder_of(policy_file):
        clear_new_files(path)
        yield
        return
    if gone_ok and not _is_there(folder):
        yield
        return
    if not _is_there(folder):
        if not make:
            raise RevokedListGone(path)
        os.makedirs(folder, exist_ok=True)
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
    "list_file",
    "refused_by",
    "still_there",
    "use_list",
    "words",
]
