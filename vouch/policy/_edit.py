"""Changing who a policy file trusts: ``vouch trust`` and ``vouch untrust``.

The file is the one the command line already uses in this folder (``--policy``,
``VOUCH_POLICY``, ``./vouch-policy.json``, then ``$VOUCH_DIR/policy.json``), so
what is trusted here is what is used here. Everything else in the file stays as
it was written. The new text must load as a policy, and mean exactly the change
that was asked for, before it takes the old one's place, in one step and with
the old file's owner and permissions.
"""

from __future__ import annotations

import contextlib
import json
import os
import re
import stat
import threading
import time
from dataclasses import dataclass
from typing import (
    Any,
    Callable,
    Dict,
    Iterator,
    List,
    Mapping,
    Optional,
    Pattern,
    Tuple,
    TypeVar,
)

from vouch._paths import name_after, path_as_found
from vouch.exceptions import PolicyError
from vouch.policy import Policy, TrustPolicy
from vouch.policy import _textedit
from vouch.policy._file import (
    cli_policy_path,
    find_policy_file,
    parse_policy_text,
    read_policy_bytes,
)

_YAML = (".yaml", ".yml")

#: How long a command waits for another one that is changing the same policy.
LOCK_SECONDS = 10.0


@dataclass(frozen=True)
class RootChange:
    """What a request to trust, or stop trusting, one root came to.

    Attributes:
      root: the DID.
      path: the policy file.
      changed: the file now differs.
      affected: others the change also concerns: they may call on their own
        without trusted roots, and need a grant from a root with them. When
        the change was not confirmed, the file is as it was.
      anyone: the root is no longer trusted, but the file accepts any issuer.
    """

    root: str
    path: str
    changed: bool
    affected: Tuple[str, ...] = ()
    anyone: bool = False


def is_personal(path: str, env: Optional[Mapping[str, str]] = None) -> bool:
    """True for ``$VOUCH_DIR/policy.json``, which only the command line reads."""
    personal = cli_policy_path(os.environ if env is None else env)
    return os.path.realpath(path) == os.path.realpath(personal)


def policy_in_use(
    path: Optional[str] = None, env: Optional[Mapping[str, str]] = None
) -> Tuple[str, bool]:
    """``(file, personal)``: the policy the command line uses in this folder,
    and whether it is the personal one, which need not exist yet."""
    source = os.environ if env is None else env
    personal = cli_policy_path(source)
    found = find_policy_file(path, source, cli=True) or personal
    return found, path_as_found(found) == path_as_found(personal)


def callers_without_a_grant(trust: TrustPolicy) -> Tuple[str, ...]:
    """Who the policy names beside its roots. Without trusted roots they may
    call on their own; with them, they need a grant from a root."""
    named = sorted((set(trust.issuers) | set(trust.keys)) - set(trust.roots))
    if trust.allow_any_issuer:
        named.append("any other caller (trust.allowAnyIssuer)")
    return tuple(named)


def root_argument(value: str) -> str:
    """A trusted root as a person types it: spaces around it, the ``https://``
    and ``/`` of a copied web address, and the ``#`` part of a copied key ID
    do not count."""
    text = re.sub(r"^https://([^/?#]+)/?$", r"\1", value.strip(), flags=re.IGNORECASE)
    return text.split("#", 1)[0] if text.startswith("did:") else text


def typed_root(value: str) -> str:
    """The DID a person means by a trusted root they typed or pasted. A domain
    is read the way a policy file reads one, in any letter case.

    Raises:
      TrustedRootError: it is neither a DID nor a domain, or it is a did:key
        that holds no whole key, so it could never match anyone.
    """
    from vouch.crypto.multikey import decode
    from vouch.policy import _Reader
    from vouch.trusted_roots import TrustedRootError, normalize_root

    text = root_argument(value)
    if text.startswith("did:key:"):
        try:
            decode(text[len("did:key:") :])
        except Exception:  # noqa: BLE001 - the decoder has several
            raise TrustedRootError(
                f"{text[:80]!r} is not a whole did:key. Copy it again; `vouch whoami` prints it"
            ) from None
    if text.startswith("did:web:"):
        # A domain has no letter case. The path after it has.
        host, colon, path = text[len("did:web:") :].partition(":")
        text = f"did:web:{host.lower().replace('%3a', '%3A')}{colon}{path}"
    if text.startswith("did:"):
        return normalize_root(text)
    root = _Reader("").did(text, "", root=True)
    if root is None:
        raise TrustedRootError(
            f"not a DID or a domain name (for example yourcompany.com): {value[:80]!r}"
        )
    return root


def _entry_to_take_out(value: str, trust: TrustPolicy) -> str:
    """The entry of ``trust`` that ``value`` names: exactly as it is written
    there, else as :func:`typed_root` reads it. Letter case does not count in
    a did:web."""
    from vouch.trusted_roots import TrustedRootError

    known = [*trust.roots, *trust.issuers, *trust.keys]
    if value.strip() in known:
        return value.strip()
    try:
        root = typed_root(value)
    except TrustedRootError as e:
        raise PolicyError(str(e)) from None
    if root not in known and root.startswith("did:web:"):
        return next((did for did in known if did.lower() == root.lower()), root)
    return root


def change_root(
    value: str,
    *,
    add: bool,
    path: Optional[str] = None,
    confirmed: bool = False,
    env: Optional[Mapping[str, str]] = None,
) -> RootChange:
    """Trust ``value`` (a DID or a domain) as a root in the policy in use here,
    or stop trusting it. To stop trusting it takes it out of ``trust.roots``,
    ``trust.issuers`` and ``trust.keys``, so nothing it signs is accepted.

    Two commands at once take turns, so neither loses the other's change.

    Raises:
      PolicyError: ``value`` is neither, the policy does not load (now or
        after the change), it would trust nobody, or it belongs to another
        user. The file is left as it is.
      OSError: the file could not be written. It is left as it is.
    """
    from vouch.trusted_roots import TrustedRootError

    if add:
        try:
            value = typed_root(value)
        except TrustedRootError as e:
            raise PolicyError(str(e)) from None
    file, personal = policy_in_use(path, env)
    if personal and add:
        os.makedirs(os.path.dirname(os.path.realpath(file)), mode=0o700, exist_ok=True)

    def change() -> RootChange:
        with one_at_a_time(file):
            return _change(value, file, personal, add, confirmed)

    return in_turns(change)


def _change(value: str, file: str, personal: bool, add: bool, confirmed: bool) -> RootChange:
    document: Any = {"version": 1}
    problems: List[Tuple[str, str]] = []
    text: Optional[str] = None
    yaml = file.lower().endswith(_YAML)
    if os.path.lexists(file) or not personal:
        raw = read_policy_bytes(file)
        document, problems = parse_policy_text(raw, file, yaml=yaml)
        text = raw.decode("utf-8")
    # It must load as it is: a change is never made on top of a broken file.
    before = Policy.from_dict(document, source=file, env={}, _problems=problems).trust
    root = value if add else _entry_to_take_out(value, before)
    named = root in before.roots or root in before.issuers or root in before.keys
    if (root in before.roots) if add else not named:
        return RootChange(root, file, False)

    if not document.get("trust"):
        document["trust"] = {}
    trust: Dict[str, Any] = document["trust"]
    proposals: Iterator[str]
    if add:
        trust["roots"] = [*(trust.get("roots") or []), root]
        change = _textedit.yaml_with_root if yaml else _textedit.json_with_root
        proposals = change(text, root) if text is not None else iter(())
    else:
        written, emptied = _take_out(trust, root)
        take = _textedit.yaml_without if yaml else _textedit.json_without
        proposals = take(text or "", written, emptied)
    after = Policy.from_dict(document, source=file, env={})
    others = callers_without_a_grant(after.trust)
    if not add and not personal and not (after.trust.roots or others):
        raise PolicyError(
            f"{root} is the only one {file} trusts, and a server that trusts nobody does not "
            "start. Trust the new one first, or stop the server"
        )
    # The first root, or none left, also changes what the others need.
    starts_or_ends = bool(before.roots) != bool(after.trust.roots)
    affected: Tuple[str, ...] = ()
    if starts_or_ends and not after.chain_required():
        affected = tuple(name for name in others if name != root)
    if affected and not confirmed:
        return RootChange(root, file, False, affected)
    by_hand = (
        f"{'Add' if add else 'Take'} {root} {'to trust.roots' if add else 'out of trust'} yourself"
    )
    replace_text(file, _new_text(file, text, document, proposals, yaml, by_hand))
    anyone = not add and after.trust.allow_any_issuer and not after.trust.roots
    return RootChange(root, file, True, affected, anyone)


def pin_entry(did: str, keys: Mapping[str, str]) -> Dict[str, str]:
    """The ``trust.keys`` entry of a did:key with its post-quantum keys
    (``{"mldsa", "slhdsa128"}``)."""
    return {"ed25519": did[len("did:key:") :], **keys}


def pin_keys(file: str, pins: Mapping[str, Mapping[str, str]]) -> List[str]:
    """Pin the post-quantum public keys in ``pins`` (did:key DID to its
    ``{"mldsa", "slhdsa128"}`` Multikeys) in ``trust.keys`` of the policy in
    ``file``, beside the Ed25519 key the did:key names. A did:key names its
    Ed25519 key alone, so its other proofs are checked with the keys pinned
    here. Returns the DIDs whose pin is new or changed. Call it inside
    :func:`one_at_a_time`.

    Pinning a key lets nobody new call: with trusted roots, the DID still
    needs a grant from a root. So a DID other than a root is pinned only when
    the policy trusts a root.

    Raises:
      PolicyError: a DID is not a did:key, the policy trusts no root for a
        DID that is not one, the policy does not load (now or after the
        change), or it is YAML.
      OSError: the file could not be written. It is left as it is.
    """
    personal = is_personal(file)
    document: Any = {"version": 1}
    problems: List[Tuple[str, str]] = []
    text: Optional[str] = None
    yaml = file.lower().endswith(_YAML)
    if os.path.lexists(file) or not personal:
        raw = read_policy_bytes(file)
        document, problems = parse_policy_text(raw, file, yaml=yaml)
        text = raw.decode("utf-8")
    before = Policy.from_dict(document, source=file, env={}, _problems=problems).trust
    if not document.get("trust"):
        document["trust"] = {}
    trust: Dict[str, Any] = document["trust"]
    written: Dict[str, Any] = trust.setdefault("keys", {})
    changed: List[str] = []
    for did, keys in pins.items():
        if not did.startswith("did:key:"):
            raise PolicyError(
                f"{did} is not a did:key: a did:web or did:webvh lists its ML-DSA key in its "
                "DID document, and nothing needs pinning"
            )
        if did not in before.roots and not before.roots:
            raise PolicyError(
                f"pinning a key for {did} would let it call on its own, because {file} trusts "
                "no root. Trust a root first: vouch trust DID"
            )
        own = pin_entry(did, keys)
        entry = written.get(did)
        old = entry if isinstance(entry, dict) else {"ed25519": entry}
        if old.get("ed25519") not in (None, own["ed25519"]):
            raise PolicyError(f"{file} pins another Ed25519 key for {did}. Fix it by hand")
        new = {**old, **own}
        if new != entry:
            written[did] = new
            changed.append(did)
    if not changed:
        return []
    Policy.from_dict(document, source=file, env={})
    by_hand = f"Add this to trust.keys yourself: {json.dumps({d: written[d] for d in changed})}"
    replace_text(file, _new_text(file, text, document, iter(()), yaml, by_hand))
    return changed


def allow_signing(file: str, did: str, entries: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Let ``did`` sign what ``entries`` say, in the policy in ``file``, and
    return the entries that were not there yet. The file is as it was when
    there are none. Call it inside :func:`one_at_a_time`.

    Raises:
      PolicyError: the policy does not load, now or after the change.
      OSError: the file could not be written. It is left as it is.
    """
    yaml = file.lower().endswith(_YAML)
    raw = read_policy_bytes(file)
    document, problems = parse_policy_text(raw, file, yaml=yaml)
    Policy.from_dict(document, source=file, env={}, _problems=problems)
    rules: List[Dict[str, Any]] = document.get("rules") or []
    own = [rule for rule in rules if rule.get("did") == did]
    # An entry with no target has the file's own.
    usual = {"target": document["target"]} if "target" in document else {}
    there = [{**usual, **entry} for rule in own for entry in rule.get("allow") or ()]
    new = [entry for entry in entries if entry not in there]
    if not new:
        return []
    if own:
        own[0]["allow"] = [*(own[0].get("allow") or []), *new]
    else:
        document["rules"] = [*rules, {"did": did, "allow": new}]
    Policy.from_dict(document, source=file, env={})
    text = raw.decode("utf-8")
    change = _textedit.yaml_with_rule if yaml else _textedit.json_with_rule
    proposals = change(text, {"did": did, "allow": new})
    by_hand = f"Add this to its rules yourself: {json.dumps({'did': did, 'allow': new})}"
    replace_text(file, _new_text(file, text, document, proposals, yaml, by_hand))
    return new


def _take_out(trust: Dict[str, Any], root: str) -> Tuple[List[Tuple[str, str]], List[str]]:
    """Take ``root`` out of ``trust``. Returns the entries as they were
    written, and the members that are gone with them."""
    from vouch.policy import _Reader

    read = _Reader("")
    written = [
        (member, entry)
        for member in ("roots", "issuers", "keys")
        for entry in trust.get(member) or ()
        if isinstance(entry, str) and read.did(entry, "", root=member == "roots") == root
    ]
    for member, entry in written:
        if member == "keys":
            del trust[member][entry]
        else:
            trust[member] = [e for e in trust[member] if e != entry]
    emptied = [member for member in dict(written) if not trust[member]]
    if "roots" in emptied and trust.get("acceptDelegates") is True:
        emptied.append("acceptDelegates")
    for member in emptied:
        del trust[member]
    return written, emptied


def _new_text(
    file: str,
    text: Optional[str],
    document: Dict[str, Any],
    proposals: Iterator[str],
    yaml: bool,
    by_hand: str,
) -> str:
    """The file's text after the change: the first proposal that reads back as
    exactly ``document``, so the rest of the file keeps its look. ``by_hand``
    says what to do when there is none."""
    try:
        for proposal in proposals:
            try:
                read, problems = parse_policy_text(proposal.encode("utf-8"), file, yaml=yaml)
            except PolicyError:
                continue
            if not problems and read == document:
                return proposal
    except (ValueError, IndexError):  # text this module does not follow
        pass
    if yaml:
        raise PolicyError(f"{file} is YAML written in a way this command cannot change. {by_hand}")
    body = json.dumps(document, indent=_indent_of(text or ""), ensure_ascii=False) + "\n"
    return body.replace("\n", "\r\n") if text and "\r\n" in text else body


def _indent_of(text: str) -> Any:
    """The indent the file uses, so an edited policy keeps its look."""
    found = re.search(r'^([ \t]+)"', text, re.MULTILINE)
    return found.group(1) if found else 2


#: The file that keeps changes to one folder apart, in every language: the
#: TypeScript SDK in Node cannot take the operating system's lock, and on
#: Windows nobody can.
LOCK_NAME = ".vouch-revoked.lock"

#: The end of the name, after ``<file>.``, of the new file a change makes.
NEW_FILE = re.compile(r"[0-9a-f]{16}\.tmp")

#: How long, in seconds, letting go of a lock file, or deleting another change's
#: new file, is tried again on Windows, where a program that looks at a file can
#: keep it for a moment.
RELEASE_SECONDS = 2.0

T = TypeVar("T")


class _Held(threading.local):
    """What this thread holds, and how its turn goes."""

    def __init__(self) -> None:
        #: The lock files, with what it wrote in each and the number of the
        #: process: a child forked meanwhile holds none of them.
        self.locks: Dict[str, Tuple[str, int]] = {}
        #: Until when :func:`in_turns` tries. None outside of it.
        self.until: Optional[float] = None
        #: Another change took the lock, or the new file.
        self.lost = False
        #: A file was put in place, so the change cannot start again.
        self.wrote = False


_held = _Held()


def in_turns(change: Callable[[], T]) -> T:
    """Do ``change``, which calls :func:`one_at_a_time`, and do it again from
    the start when another program took over before anything was written, for
    at most :data:`LOCK_SECONDS`."""
    _held.until = until = time.monotonic() + LOCK_SECONDS
    try:
        while True:
            _held.lost = _held.wrote = False
            try:
                done = change()
            except PolicyError:
                if _held.lost and not _held.wrote and time.monotonic() < until:
                    continue
                raise
            if not _held.lost or _held.wrote or time.monotonic() >= until:
                return done
    finally:
        _held.until = None


def deadline() -> float:
    """Until when this change waits for its locks: :data:`LOCK_SECONDS` from
    its start (:func:`in_turns`), or from now."""
    return time.monotonic() + LOCK_SECONDS if _held.until is None else _held.until


@contextlib.contextmanager
def one_at_a_time(file: str, *others: str) -> Iterator[None]:
    """Hold the folder of ``file`` while its policy is read and written, so
    two commands never work from the same old text. Two locks are taken: the
    operating system's (``flock`` on the folder, where there is one), which
    goes when the command ends however it ends, and the lock file
    :data:`LOCK_NAME` in the folder, which the Rust core and the TypeScript
    SDK in Node take too. The first is held for as long as the second is
    there, and the file says so: whoever holds the first later knows that a
    file still there was left behind.

    A lock file can be taken away from a program that still runs, such as one
    that was stopped for a long time. Looking at the lock before the rename is
    not enough: the program can be stopped between the two. So every change
    goes in this order, in every language:

    1. Take the lock.
    2. Delete the new files that other changes made for each file it reads
       (:func:`clear_new_files`).
    3. Read.
    4. Write its own new file.
    5. See that the lock is still its own.
    6. Rename the new file over the old one.

    A new file that a slower program made before step 2 is gone, so its rename
    fails. One it makes later is made after this change took the lock, so its
    step 5 sees that. core/vouch-core/src/revoked_file.rs says more.

    This does steps 1 and 2 for ``file`` and ``others``, all in one folder.
    Another file the change reads needs :func:`clear_new_files` first.
    :func:`replace_text` does steps 4 to 6.

    Raises:
      PolicyError: something else kept the folder locked for
        :data:`LOCK_SECONDS`.
    """
    folder = os.path.dirname(os.path.realpath(file)) or "."
    until = deadline()
    with _folder_locked(folder, until) as flock, _lock_file(folder, until, flock):
        for each in (file, *others):
            clear_new_files(each)
        yield


def clear_new_files(file: str, ends: Pattern[str] = NEW_FILE) -> None:
    """Delete the new files that other changes made for ``file``, before it is
    read, so none of them can still take its place (:func:`one_at_a_time`).
    ``ends``: how their names end after ``<file>.``. Only files with exactly
    such a name go, never a link or a folder. It does nothing when this thread
    has no lock file in the folder: then nothing in it can be changed.

    Raises:
      PolicyError: one cannot be deleted, so its program could still put it in
        place.
      OSError: the folder cannot be read.
    """
    folder, name = os.path.split(os.path.realpath(file))
    if os.path.join(folder or ".", LOCK_NAME) not in _held.locks:
        return
    for entry in os.listdir(folder):
        end = name_after(entry, name)
        if not end or end[0] != "." or not ends.fullmatch(end[1:]):
            continue
        left = os.path.join(folder, entry)
        until = time.monotonic() + RELEASE_SECONDS
        while True:
            try:
                if stat.S_ISREG(os.lstat(left).st_mode):
                    os.unlink(left)
            except FileNotFoundError:
                pass
            except OSError as e:
                if os.name == "nt" and time.monotonic() < until:
                    time.sleep(0.02)
                    continue
                raise PolicyError(
                    f"cannot change {file}: another change left {left}, and it cannot be "
                    f"deleted: {e.strerror}"
                ) from None
            break


def folder_busy(folder: str, hint: str = "") -> PolicyError:
    return PolicyError(
        f"another program keeps the folder {folder} locked. Nothing was changed. Try again "
        f"when it is done{hint}"
    )


@contextlib.contextmanager
def _folder_locked(folder: str, until: float) -> Iterator[bool]:
    """``flock`` on the folder, where there is one. Gives whether it is held."""
    if os.name != "posix":  # pragma: no cover - a folder cannot be locked there
        yield False
        return
    me = os.getpid()
    try:
        fd = os.open(folder, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
    except OSError:
        yield False  # no such folder, or not readable: what follows says so
        return
    held = False
    try:
        held = flock_in_time(fd, folder, until)
        yield held
    finally:
        # Closing it is not enough: a child forked meanwhile has it open too,
        # and would keep the lock. That child must not let it go either.
        if held and os.getpid() == me:
            import fcntl

            fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


def flock_in_time(fd: int, folder: str, until: float) -> bool:
    """``flock`` on the open file ``fd``, which keeps the changes in ``folder``
    apart, waited for until ``until``. False: this system or this disk has no
    such lock.

    Raises:
      PolicyError: something else kept it for all that time.
    """
    try:
        import fcntl
    except ImportError:  # pragma: no cover - not POSIX
        return False
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except BlockingIOError:
            if time.monotonic() >= until:
                raise folder_busy(folder) from None
            time.sleep(0.05)
        except OSError:  # a file system without locks
            return False


def _lock_rule(rule: str, **members: Any) -> Dict[str, Any]:
    """One of the core's rules for the lock file, the same in every language."""
    from vouch import _corecall

    answer: Dict[str, Any] = _corecall.call("revoked_list_file", {"fn": rule, **members})
    return answer


def lock_text(flock: bool = False) -> str:
    """What this program writes in a lock file. It names the program, when it
    started, and this computer, says whether it holds ``flock`` on the folder,
    and is new for every lock."""
    return str(_lock_rule("lockText", flock=flock)["text"])


@contextlib.contextmanager
def _lock_file(folder: str, until: float, flock: bool) -> Iterator[None]:
    """The lock file in ``folder``, made only when it is not there, holding
    :func:`lock_text`. Taken away afterwards, when it is still ours. ``flock``:
    the folder is held that way too.

    It goes on with no lock file only when the folder is not there, or (with
    ``flock`` held) when this user may not write it, so can change nothing in
    it: what follows says so. Access denied otherwise, or a busy file system,
    is waited out like a lock that is held: on Windows a lock file being let
    go refuses access for a moment. Anything else refuses."""
    import errno

    lock = os.path.join(folder, LOCK_NAME)
    ours = lock_text(flock)
    while True:
        try:
            fd = os.open(lock, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        except FileExistsError:
            # Taken away when its program has ended (core/vouch-core/src/lock_owner.rs).
            looked = _lock_rule("lockClear", path=os.path.abspath(lock), flock=flock)
            if not looked["cleared"] and time.monotonic() >= until:
                raise folder_busy(folder, looked["hint"]) from None
            time.sleep(0.05)
            continue
        except (FileNotFoundError, NotADirectoryError):
            yield  # no such folder: what follows says so
            return
        except OSError as e:
            denied = e.errno in (errno.EACCES, errno.EPERM)
            if denied and os.name == "posix" and not os.access(folder, os.W_OK):
                yield  # a folder this user may not write
                return
            if not denied and e.errno != errno.EBUSY:
                raise OSError(e.errno, e.strerror, folder) from None
            if time.monotonic() >= until:
                raise folder_busy(folder) from None
            time.sleep(0.05)
            continue
        break
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as made:
            if os.name == "posix":
                # Whatever this user's usual mode is. It holds nothing secret,
                # and a program of another user has to see whose it is.
                with contextlib.suppress(OSError):
                    os.fchmod(fd, 0o644)
            made.write(ours)
    except OSError as e:
        # A full disk: take away what was written of it.
        with contextlib.suppress(OSError):
            if ours.startswith(_read_lock(lock)):
                os.unlink(lock)
        raise OSError(e.errno, e.strerror, folder) from None
    me = os.getpid()
    _held.locks[lock] = (ours, me)
    try:
        yield
    finally:
        del _held.locks[lock]
        if os.getpid() == me:  # and no child forked meanwhile
            _let_go(lock, ours)


def _let_go(lock: str, ours: str) -> None:
    """Take the lock file away, when it is still ours. On Windows a program
    that looks at it can keep it for a moment, so it is tried again for up to
    two seconds."""
    until = time.monotonic() + RELEASE_SECONDS
    while True:
        try:
            if _read_lock(lock) == ours:
                os.unlink(lock)
            return
        except FileNotFoundError:
            return
        except OSError:
            if os.name == "posix" or time.monotonic() >= until:
                return
        time.sleep(0.02)


def still_held(file: str) -> None:
    """Refuse to change ``file`` when a lock file this thread made is not its
    own any more. Asked just before a new file takes the old one's place.

    Raises:
      PolicyError: one is gone, or another program's, such as the one this
        process was forked from.
    """
    for lock, (ours, pid) in _held.locks.items():
        try:
            same = pid == os.getpid() and _read_lock(lock) == ours
        except OSError:
            same = False
        if not same:
            raise _lost(lock, file)


def _lost(lock: str, file: str) -> PolicyError:
    _held.lost = True
    return PolicyError(
        f"another program took over the lock {lock} before {file} was changed, so it was not "
        "changed. Try again"
    )


def put_in_place(new: str, file: str, real: str) -> None:
    """Rename ``new`` over ``real``, the file that ``file`` names, when the
    locks are still this thread's. A new file that is not there any more was
    taken away by the next change.

    Raises:
      PolicyError: another program has the turn now.
      OSError: the rename failed.
    """
    still_held(file)
    try:
        os.replace(new, real)
    except FileNotFoundError:
        for lock in _held.locks:
            raise _lost(lock, file) from None
        raise
    _held.wrote = True


def _read_lock(lock: str) -> str:
    """The lock file's text. On Windows it is opened so that others may still
    delete it, as the lock's owner does when it lets go."""
    if os.name == "nt":  # pragma: no cover - Windows only
        return _read_shared(lock)
    with open(lock, encoding="utf-8", errors="replace") as held:
        return held.read()


def _read_shared(lock: str) -> str:  # pragma: no cover - Windows only
    import ctypes
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    kernel.CreateFileW.restype = wintypes.HANDLE
    kernel.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    generic_read, share_all, open_existing = 0x80000000, 0x7, 3
    for _attempt in range(3):
        handle = kernel.CreateFileW(lock, generic_read, share_all, None, open_existing, 0, None)
        if handle not in (None, wintypes.HANDLE(-1).value):
            import msvcrt

            fd = msvcrt.open_osfhandle(handle, os.O_RDONLY)
            with os.fdopen(fd, encoding="utf-8", errors="replace") as held:
                return held.read()
        if ctypes.get_last_error() in (2, 3):  # not found
            raise FileNotFoundError(lock)
        time.sleep(0.02)
    with open(lock, encoding="utf-8", errors="replace") as held:
        return held.read()


def replace_text(
    file: str, text: str, *, private: bool = False, like: Optional[str] = None
) -> None:
    """Write ``text`` in place of ``file`` in one step. A link is followed to
    the file it names, and the owner and permissions stay; with ``private``
    others lose the right to change it. A new file gets the owner and the
    permissions of ``like``. Call it inside :func:`one_at_a_time`: it refuses
    (PolicyError) when the lock is not this thread's any more."""
    real = os.path.realpath(file)
    folder = os.path.dirname(real)
    try:
        old: Optional[os.stat_result] = os.stat(real)
    except FileNotFoundError:
        old = None if like is None else os.stat(like)
        os.makedirs(folder, mode=0o700, exist_ok=True)
    temporary = f"{real}.{os.urandom(8).hex()}.tmp"
    try:
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except OSError as e:
        # Its name means nothing to anybody. The folder is what does not let us in.
        raise OSError(e.errno, e.strerror, folder) from None
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as handle:
            if old is not None and os.name == "posix":
                _keep_owner(handle.fileno(), file, old, private)
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        put_in_place(temporary, file, real)
    except BaseException as e:
        with contextlib.suppress(OSError):
            os.unlink(temporary)
        if isinstance(e, OSError):  # a full disk names no file, or the temporary one
            raise OSError(e.errno, e.strerror, file) from None
        raise


def _keep_owner(fd: int, file: str, old: os.stat_result, private: bool) -> None:
    new = os.fstat(fd)
    if (new.st_uid, new.st_gid) != (old.st_uid, old.st_gid):
        try:
            os.fchown(fd, old.st_uid, old.st_gid)
        except OSError:
            raise PolicyError(
                f"{file} belongs to another user or group, which this user cannot keep. Run the "
                "command as the file's owner"
            ) from None
    mode = stat.S_IMODE(old.st_mode)
    os.fchmod(fd, mode & ~(stat.S_IWGRP | stat.S_IWOTH) if private else mode)


__all__ = [
    "RootChange",
    "callers_without_a_grant",
    "change_root",
    "clear_new_files",
    "in_turns",
    "one_at_a_time",
    "policy_in_use",
    "replace_text",
    "root_argument",
    "typed_root",
]
