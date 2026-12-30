"""What only a person decides about a signed call that cannot be signed.

Such a call is refused, and nothing an agent or its code passes in changes
that. Two things do, and a person does them:

- The computer's admin account lets such calls run unsigned, for one user,
  when they are not under a grant: a file only it can write,
  ``/etc/vouch/unsigned-calls/<user name>``, holding the word ``run``.
  ``vouch unsigned run`` prints the one line to run with ``sudo``; ``vouch
  unsigned refuse`` prints the line that removes it.
- When no identity is saved at all, the person at the terminal is asked once
  whether to make one now. On a typed yes, it is made in this process, the
  way ``vouch init`` makes one without questions (locked with
  ``VOUCH_KEY_PASSPHRASE`` when that is set), and the call signs. The
  question goes to the terminal, never into the refusal a framework hands
  back to a model, so a model cannot answer it.
"""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import logging
import os
import select
import signal
import stat
import sys
import threading
import time
from typing import Any, List, NamedTuple, Optional, Set, Tuple

from vouch import _wrapped
from vouch.keys import make_identity, passphrase_from_env

# Every module the question uses is loaded with this one, never while a call
# waits to be signed: a module put in the program's folder later (a
# ``termios.py``, say) is then never the one that runs.
try:
    import fcntl  # noqa: F401 - what saving the new identity locks its files with
    import pwd
    import termios
except ImportError:  # Windows: no user list, and nobody is asked
    pwd = termios = None  # type: ignore[assignment]
try:  # what the post-quantum key of a new identity is made with
    from pqcrypto.sign import ml_dsa_44 as _ML_DSA_44  # noqa: F401
except Exception:  # noqa: BLE001 - optional: the identity is made without that key
    _ML_DSA_44 = None


def _load_fstatfs() -> Any:
    """The C library's ``fstatfs``, which says what filesystem an open file
    is on, or None where there is none (then, on Linux, the admin file is
    not used)."""
    if not sys.platform.startswith("linux"):
        return None
    try:
        import ctypes

        found = ctypes.CDLL(None, use_errno=True).fstatfs
    except Exception:  # noqa: BLE001 - no C library to ask: the file is not used
        return None
    found.argtypes = [ctypes.c_int, ctypes.c_void_p]
    found.restype = ctypes.c_int
    # f_type, the first field of struct statfs: a C long, but 32 bits on s390.
    kind = ctypes.c_uint if os.uname().machine.startswith("s390") else ctypes.c_long
    return found, ctypes, kind


_FSTATFS = _load_fstatfs()

logger = logging.getLogger("vouch.autosign")

#: The folder only the computer's admin account can change. In it,
#: ``unsigned-calls/<user name>`` holds the word ``run`` when that user's
#: signed calls that cannot be signed may run unsigned.
ADMIN_FOLDER = "/etc/vouch"
UNSIGNED_FOLDER = "unsigned-calls"
#: The admin account: only files and folders it owns, and nobody else can
#: change, are used.
ADMIN_UID = 0
RUN, REFUSE = "run", "refuse"
#: This program's own folder in Linux's ``/proc``. In it, ``uid_map`` says
#: how its user ids map onto the computer's (only the computer's own user
#: namespace maps every id onto itself, with one line), ``status`` gives its
#: real user id, and ``ns/user`` is its user namespace. A kernel built
#: without user namespaces has neither ``uid_map`` nor ``ns/user``.
PROC_SELF = "/proc/self"
_UID_MAP, _STATUS, _USER_NS = "uid_map", "status", "ns/user"
#: What ``fstatfs`` says of the kernel's own ``/proc`` (procfs). A folder
#: mounted over it is on another filesystem.
PROC_SUPER_MAGIC = 0x9FA0
_WHOLE_MAP = [b"0", b"0", b"4294967295"]
_LINUX = sys.platform.startswith("linux")
#: How long the question waits for its answer.
ASK_SECONDS = 60.0
#: The longest single wait for the answer, so a Ctrl-C is acted on at once.
_CTRL_C_STEP = 0.1
#: What says this program runs in a container, where nobody is asked.
CONTAINER_FILES = ("/.dockerenv", "/run/.containerenv")
CONTAINER_VARIABLES = ("container", "KUBERNETES_SERVICE_HOST")
_MOST_BYTES = 64
_MOST_NAME = 80

#: The kinds of reason already warned about, so each one is said once.
_WARNED: Set[str] = set()
_MOST_WARNED = 100
#: When the line that more reasons came was last logged (``time.monotonic()``).
_MORE_SAID: Optional[float] = None
#: Taken by the one question a process asks, and never given back.
_ASKED = threading.Lock()


def _fs_type(fd: int) -> int:
    """The type of the filesystem the open file ``fd`` is on: ``f_type``
    of ``fstatfs``.

    Raises:
        OSError: it cannot be found.
    """
    if _FSTATFS is None:
        raise OSError("the C library's fstatfs cannot be used here")
    fstatfs, ctypes, kind = _FSTATFS
    found = ctypes.create_string_buffer(512)  # more than any struct statfs
    if fstatfs(fd, found) != 0:
        number = ctypes.get_errno()
        raise OSError(number, os.strerror(number))
    return int(kind.from_buffer(found).value)


class _NotUsed(Exception):
    """The file is there but is not used: the message says why."""


class _NotHere(_NotUsed):
    """This program cannot use the file where it runs now: the message says
    why. Nothing about the file is wrong."""


class _NoKernelCheck(OSError):
    """There is no way here to ask the kernel who this program's user is."""


def _open_proc_self() -> int:
    """This program's own folder in the kernel's ``/proc``, opened once, so
    every file read next is read from it.

    Raises:
        _NoKernelCheck: what filesystem it is on cannot be found.
        OSError: it cannot be opened, or it is not on the kernel's procfs
            (a folder mounted over it, in a mount namespace of the program's
            own, is on another filesystem).
    """
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0)
    folder = os.open(PROC_SELF, flags)
    try:
        try:
            kind = _fs_type(folder)
        except OSError as e:
            raise _NoKernelCheck(str(e.strerror or e)) from None
        if kind != PROC_SUPER_MAGIC:
            raise OSError(f"{PROC_SELF} is not the kernel's /proc")
    except BaseException:
        os.close(folder)
        raise
    return folder


def _read_in(folder: int, name: str) -> Optional[bytes]:
    """The file ``name`` in the folder :func:`_open_proc_self` opened, or
    None when it is not there.

    Raises:
        OSError: it cannot be read, or another file is mounted over it.
    """
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_NOCTTY  # Linux only
    try:
        fd = os.open(name, flags | getattr(os, "O_CLOEXEC", 0), dir_fd=folder)
    except FileNotFoundError:
        return None
    try:
        if os.fstat(fd).st_dev != os.fstat(folder).st_dev:  # not that same procfs
            raise OSError(f"{PROC_SELF}/{name} is not a file of the kernel's /proc")
        return os.read(fd, 65536)
    finally:
        os.close(fd)


def _there(folder: int, name: str) -> bool:
    """Whether ``name`` is in the folder :func:`_open_proc_self` opened."""
    try:
        os.stat(name, dir_fd=folder, follow_symlinks=False)
    except FileNotFoundError:
        return False
    return True


def _status_number(status: bytes, field: bytes) -> int:
    """The first number on the ``field`` line of ``/proc/self/status``:
    ``Uid:`` (the real user id) or ``Pid:``.

    Raises:
        OSError: there is no such line.
    """
    for line in status.splitlines():
        fields = line.split()
        if fields[:1] == [field] and len(fields) > 1 and fields[1].isdigit():
            return int(fields[1])
    raise OSError(f"{PROC_SELF}/{_STATUS} has no {field.decode()} line")


def _kernel_view() -> Tuple[Optional[List[List[bytes]]], int]:
    """What the kernel says of this program: the lines of its ``uid_map``
    (None on a kernel built without user namespaces) and its real user id,
    from its very own folder (its ``status`` names this process).

    Raises:
        _NoKernelCheck: the kernel cannot be asked here.
        _NotHere: ``uid_map`` and ``ns/user`` disagree on whether this
            kernel has user namespaces, or the folder is another program's.
        OSError: one of them cannot be read, or is not the kernel's.
    """
    folder = _open_proc_self()
    try:
        uid_map = _read_in(folder, _UID_MAP)
        has_user_ns = _there(folder, _USER_NS)
        status = _read_in(folder, _STATUS)
    finally:
        os.close(folder)
    if (uid_map is None) == has_user_ns:  # a kernel has both, or neither
        raise _NotHere(f"this program's {PROC_SELF} is not as the kernel makes it")
    if status is None:
        raise OSError(f"{PROC_SELF}/{_STATUS} is not there")
    if _status_number(status, b"Pid:") != os.getpid():
        raise _NotHere(f"this program's {PROC_SELF} is another program's")
    lines = None if uid_map is None else [ln.split() for ln in uid_map.splitlines() if ln.strip()]
    return lines, _status_number(status, b"Uid:")


def _name_of(uid: int) -> Optional[str]:
    """The name of user ``uid`` in the system's user list (``pwd``), or None
    on a system without one, or for a name that cannot be a file name."""
    if pwd is None:
        return None
    try:
        name = pwd.getpwuid(uid).pw_name
    except (KeyError, AttributeError):
        return None
    if not name or name in (".", "..") or "/" in name or "\0" in name:
        return None
    return name


class _User(NamedTuple):
    """This program's user, found once when the module loads."""

    #: The real user id the kernel gives (on Linux, never ``os.getuid()``,
    #: which can be made to say another, as fakeroot does).
    uid: Optional[int]
    #: Its name in the system's user list.
    name: Optional[str]
    #: Why there is no name, when that is not because the system has no
    #: user list.
    problem: Optional[str]


def _find_user() -> _User:
    """This program's user (see :class:`_User`). A system with no user list
    (Windows) has none, and is never asked who it is."""
    getuid = getattr(os, "getuid", None)
    if pwd is None or getuid is None:
        return _User(None, None, None)
    if not _LINUX:
        uid = getuid()
        return _User(uid, _name_of(uid), None)
    try:
        uid = _kernel_view()[1]
    except _NoKernelCheck as e:
        return _User(None, None, f"no kernel check of this program's user is available ({e})")
    except (OSError, _NotUsed) as e:
        return _User(None, None, f"this program's user cannot be read ({e})")
    name = _name_of(uid)
    return _User(uid, name, None if name else f"user {uid} has no usable name")


def _user_name() -> Optional[str]:
    """This user's name, for the real user id, or None when it cannot be
    found (see :func:`_find_user`)."""
    return _find_user().name


#: Found once per process, from the kernel and the user list: no environment
#: variable changes it.
_USER = _find_user()
USER_NAME: Optional[str] = _USER.name
USER_UID: Optional[int] = _USER.uid
#: Why ``USER_NAME`` is None on a system that has a user list.
USER_PROBLEM: Optional[str] = _USER.problem


def _check_user() -> None:
    """Raise :class:`_NotHere` unless this program runs as its real user in
    the computer's own user namespace, so the admin account that owns the
    file is the computer's own and the file is this user's. Inside a user
    namespace of its own (``unshare -U``, a rootless container) a program
    sees its own files as the admin account's, and it can put a folder of
    its own over ``/etc``; under fakeroot it is told it is the admin account.
    What the kernel says is read only from its own procfs (see
    :func:`_open_proc_self`). A kernel built without user namespaces has
    only the computer's own. On Linux, a program whose user cannot be read
    is refused too. Other systems have no user namespaces."""
    if not _LINUX:
        return
    try:
        lines, uid = _kernel_view()
    except _NoKernelCheck as e:
        raise _NotHere(f"no kernel check of this program's user is available ({e})") from None
    except OSError as e:
        raise _NotHere(f"this program's user cannot be read ({e.strerror or e})") from None
    if lines is not None and lines != [_WHOLE_MAP]:  # None: the kernel has no user namespaces
        raise _NotHere("this program runs in a user namespace of its own")
    if uid != os.getuid():
        raise _NotHere("this program is not told its real user id")
    if uid != USER_UID:
        raise _NotHere("this program's user changed after it started: start it as that user")


def unsigned_calls_path() -> Optional[str]:
    """The file that lets this user's signed calls that cannot be signed run
    unsigned, or None when this system has no such place, or this program's
    user cannot be found (``USER_PROBLEM`` says why): then they are always
    refused."""
    if USER_NAME is None:
        return None
    return os.path.join(ADMIN_FOLDER, UNSIGNED_FOLDER, USER_NAME)


def _admins_alone(seen: os.stat_result) -> None:
    """Raise :class:`_NotUsed` unless the admin account owns it and nobody
    else can change it."""
    if seen.st_uid != ADMIN_UID:
        raise _NotUsed("the admin account does not own it")
    if seen.st_mode & 0o022:
        raise _NotUsed(f"others can change it: its mode is {stat.S_IMODE(seen.st_mode):o}")


def _check_places(path: str, check_user: bool = True) -> bool:
    """Check the two folders and the file at ``path``, as far as they are
    there: none is a link, the first two are folders and the last a plain
    file (never a pipe), and the admin account owns each, with nobody else
    able to change it. Once all three are there, the program's user is
    checked too, unless the caller did that already (``check_user``; see
    :func:`_check_user`). False when one of them is not there.

    Raises:
        _NotHere: this program cannot use the file where it runs now.
        _NotUsed: one of them is not as it should be.
        OSError: one of them cannot be looked at.
    """
    for at in (ADMIN_FOLDER, os.path.dirname(path), path):
        try:
            seen = os.lstat(at)
        except FileNotFoundError:
            return False
        what = "it" if at == path else at
        if stat.S_ISLNK(seen.st_mode):
            raise _NotUsed(f"{what} is a link")
        if at != path and not stat.S_ISDIR(seen.st_mode):
            raise _NotUsed(f"{what} is not a folder")
        if at == path and not stat.S_ISREG(seen.st_mode):
            raise _NotUsed("it is not a plain file")
        try:
            _admins_alone(seen)
        except _NotUsed as e:
            raise _NotUsed(f"{what}: {e}" if at != path else str(e)) from None
    if check_user:
        _check_user()
    return True


def program_problem() -> Optional[str]:
    """Why this program cannot use the admin file where it runs now (in a
    user namespace of its own, say), whatever the file holds; None when it
    can, or when this system has no such file. Nothing about the file is
    wrong then."""
    path = unsigned_calls_path()
    if path is None:
        return None
    try:
        _check_user()
    except _NotHere as e:
        return f"this program cannot use {path} here ({e})"
    return None


def places_problem(check_user: bool = True) -> Optional[str]:
    """Why the admin file, or a folder it goes in, is not used, whatever the
    file holds; None when they are in order or not made yet. With
    ``check_user``, first why this program cannot use it here (see
    :func:`program_problem`). While there is a problem, ``vouch unsigned``
    prints no line to run as the admin account: that line could write or
    remove through a link."""
    path = unsigned_calls_path()
    if path is None:
        return None
    if check_user:
        problem = program_problem()
        if problem is not None:
            return problem
    try:
        _check_places(path, check_user=False)
    except _NotUsed as e:
        return f"{path} is not used ({e})"
    except OSError as e:
        return f"{path} cannot be read ({e.strerror or e})"
    return None


def _read() -> bool:
    """True when the file says ``run``; False when it is not there.

    It is used only when it is a plain file (never a link or a pipe) in two
    folders (never links), all three owned by the admin account and
    changeable by nobody else (see :func:`_check_places`), and holds the one
    word ``run``.

    Raises:
        _NotUsed: it is there, but not used.
        OSError: it cannot be read.
    """
    path = unsigned_calls_path()
    if path is None or not _check_places(path):
        return False
    flags = os.O_RDONLY | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags | getattr(os, "O_CLOEXEC", 0))
    try:
        mine = os.fstat(fd)
        if not stat.S_ISREG(mine.st_mode):
            raise _NotUsed("it is not a plain file")
        _admins_alone(mine)
        data = os.read(fd, _MOST_BYTES + 1)
    finally:
        os.close(fd)
    if len(data) > _MOST_BYTES or data.strip() != RUN.encode():
        raise _NotUsed(f"it does not hold the one word {RUN}")
    return True


def unsigned_calls() -> str:
    """``"run"`` when the admin account let this user's signed calls that
    cannot be signed run unsigned, else ``"refuse"``: also when the file is
    missing, or cannot be read or used (that is warned about, once)."""
    try:
        allowed = _read()
    except _NotHere as e:
        _warn_once(
            f"this program cannot use {unsigned_calls_path()} here ({e}), so calls that cannot "
            "be signed are refused",
            "program",
        )
        return REFUSE
    except _NotUsed as e:
        _warn_once(
            f"{unsigned_calls_path()} is not used ({e}), so calls that cannot be signed are refused",
            "file",
        )
        return REFUSE
    except OSError as e:
        _warn_once(
            f"{unsigned_calls_path()} cannot be read ({e.strerror or e}), so calls that cannot "
            "be signed are refused",
            "file",
        )
        return REFUSE
    return RUN if allowed else REFUSE


def _warn_once(line: str, kind: str) -> None:
    """Log ``line`` as a warning, once for each ``kind`` of reason: a fixed
    word, never text that changes from call to call. Past ``_MOST_WARNED``
    kinds, one line says more reasons came, at most once a minute.

    It takes no lock. On Python 3.9 a Ctrl-C that lands as a ``with lock:``
    block ends can leave the lock held, and every later call would wait for
    it. Without one, two threads at worst both log the same kind once."""
    global _MORE_SAID
    if kind in _WARNED:
        return
    if len(_WARNED) < _MOST_WARNED:
        _WARNED.add(kind)
    else:
        now = time.monotonic()
        if _MORE_SAID is not None and now - _MORE_SAID < 60:
            return
        _MORE_SAID = now
        line = "more reasons came for refusing or for running calls unsigned; the last: " + line
    logger.warning("Vouch Protocol: %s.", line)


def may_run_unsigned(name: str, cause: str, granted: bool, kind: str = "other") -> bool:
    """Whether a call to ``name`` that cannot be signed (``cause`` says why)
    runs unsigned: only when it is not under a grant (``granted``, or
    ``VOUCH_GRANT``), and only when the admin account let such calls run (see
    :func:`unsigned_calls`). Each ``kind`` of reason is logged once, as a
    warning."""
    from vouch._operator_grant import GRANT_ENV

    if granted or GRANT_ENV in os.environ or unsigned_calls() != RUN:
        return False
    _warn_once(
        f"{name} runs unsigned: {cause}. The admin account let calls that cannot be signed "
        "run unsigned (`vouch unsigned`); later calls for this reason run without another "
        "warning",
        "unsigned: " + kind,
    )
    return True


# -- reading from the terminal -------------------------------------------------


def _in_a_container() -> bool:
    """This program runs in a container (Docker, Podman, systemd-nspawn,
    Kubernetes). One can be given a terminal nobody types at (``docker run
    -t`` without ``-i``, ``tty: true``), so nobody is asked there: the
    refusal says what to run instead."""
    if any(os.environ.get(name) for name in CONTAINER_VARIABLES):
        return True
    return any(os.path.exists(path) for path in CONTAINER_FILES)


def _a_person_is_here() -> bool:
    """Standard input (file 0, the program's own) and standard error are
    both a terminal, this program runs in its foreground and not in a
    container (see :func:`_in_a_container`), and the terminal reads whole
    lines: a person runs it and can answer. A job sent to the background
    (``&``) is not asked, since what the person types goes to their shell.
    Nor is a full-screen program that reads each key itself (the terminal in
    raw or cbreak mode)."""
    if termios is None or not hasattr(os, "tcgetpgrp"):
        return False
    try:
        fd = sys.stdin.fileno()
        return bool(
            fd == 0
            and os.isatty(0)
            and sys.stdin.isatty()
            and sys.stderr.isatty()
            and os.tcgetpgrp(fd) == os.getpgrp()
            and termios.tcgetattr(fd)[3] & termios.ICANON
            and not _in_a_container()
        )
    except Exception:  # noqa: BLE001 - no terminal to ask at (termios.error and the like)
        return False


def drop_typed_ahead(fd: int) -> None:
    """Throw away what was typed at the terminal before a question was shown,
    so nothing typed earlier answers it."""
    if termios is not None:
        with contextlib.suppress(termios.error, OSError):
            termios.tcflush(fd, termios.TCIFLUSH)


def _open_terminal() -> Optional[int]:
    """The question's own way to read this program's terminal: ``/dev/tty``,
    opened again, so its reads never wait. Standard input stays as it is.
    None when there is none, or this program is not in its foreground (then
    it is not the terminal :func:`_a_person_is_here` found)."""
    if termios is None or not hasattr(os, "tcgetpgrp"):
        return None
    flags = os.O_RDWR | getattr(os, "O_NOCTTY", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open("/dev/tty", flags | getattr(os, "O_CLOEXEC", 0))
    except OSError:
        return None
    try:
        if os.tcgetpgrp(fd) == os.getpgrp():
            return fd
    except OSError:
        pass
    os.close(fd)
    return None


def read_line(fd: int, deadline: float) -> Optional[str]:
    """One line typed at the terminal ``fd``, without its line end, or None
    when ``deadline`` (``time.monotonic()``) passes first. On a ``fd`` whose
    reads never wait (see :func:`_open_terminal`), a line that another reader
    of the terminal takes first never holds it past the deadline.

    Raises:
        EOFError: the end of the input (Ctrl-D).
        KeyboardInterrupt: Ctrl-C, on the main thread.
    """
    while True:
        left = deadline - time.monotonic()
        if left <= 0:
            return None
        # Wait in short steps. The system may hand a Ctrl-C to another thread
        # of this program, and then this wait is not cut short: Python acts on
        # it only once the wait ends, so one long wait would hold the
        # program until the deadline.
        if not select.select([fd], [], [], min(left, _CTRL_C_STEP))[0]:
            continue
        try:
            data = os.read(fd, 4096)  # the terminal hands over one whole line
        except BlockingIOError:  # another reader took that line first
            continue
        if not data:
            raise EOFError
        return data.decode("utf-8", errors="replace").rstrip("\r\n")


def _shown(name: str) -> str:
    """``name`` as it is safe to write to a terminal: each control character
    written as its escape, and cut to a sensible length."""
    shown = "".join(
        c if c.isprintable() else c.encode("unicode_escape").decode("ascii") for c in str(name)
    )
    return shown if len(shown) <= _MOST_NAME else shown[: _MOST_NAME - 3] + "..."


# -- the question ----------------------------------------------------------------


def _may_ask(signer: Any, parent: Any) -> bool:
    """Whether a question could be asked at all, before anything is looked
    at. Whether a person is at the terminal is checked last, once the call is
    known to have found no identity (see :func:`_a_person_is_here`)."""
    from vouch._operator_grant import GRANT_ENV

    return (
        signer is None
        and parent is None
        and GRANT_ENV not in os.environ
        and os.name == "posix"
        and "CI" not in os.environ
        and not os.environ.get("VOUCH_KEY")
        and not os.environ.get("VOUCH_DID")
        and not _ASKED.locked()
    )


def _in_a_signal_handler() -> bool:
    """The call is made from a Python signal handler, which must not wait."""
    handlers = set()
    for number in signal.valid_signals():
        try:
            handler = signal.getsignal(number)
        except (ValueError, OSError):
            continue
        handler = getattr(handler, "func", handler)  # a functools.partial
        code = getattr(getattr(handler, "__func__", handler), "__code__", None)
        if code is not None:
            handlers.add(code)
    frame = sys._getframe(1)
    while frame is not None:
        if frame.f_code in handlers:
            return True
        frame = frame.f_back
    return False


def _none_saved() -> bool:
    """The call's own look found no identity saved at all, and the call is
    not made inside a look or a signal handler."""
    from vouch import autosign

    look = autosign._LOOKING.get()
    return (
        autosign._USED.get() == (autosign.NO_IDENTITY_PROBLEM, False)
        and (look is None or not look.running)
        and not _in_a_signal_handler()
    )


_IN_A_COROUTINE = inspect.CO_COROUTINE | inspect.CO_ITERABLE_COROUTINE | inspect.CO_ASYNC_GENERATOR
#: The Qt modules whose event loop a question would stop.
_QT_CORES = ("PySide6.QtCore", "PyQt6.QtCore", "PySide2.QtCore", "PyQt5.QtCore")


def _loop_running() -> bool:
    """An event loop runs on this thread, so a question would stop it:
    asyncio's, another one (trio, for example) that runs the coroutine this
    call is made from, Tk's (the call is made from a Tk callback) or Qt's."""
    try:
        asyncio.get_running_loop()
        return True
    except RuntimeError:
        pass
    tk = getattr(sys.modules.get("tkinter"), "CallWrapper", None)  # runs each Tk callback
    tk_callback = getattr(vars(tk).get("__call__") if tk is not None else None, "__code__", None)
    frame = sys._getframe(1)
    while frame is not None:
        if frame.f_code.co_flags & _IN_A_COROUTINE or frame.f_code is tk_callback:
            return True
        frame = frame.f_back
    for name in _QT_CORES:
        core = sys.modules.get(name)
        try:
            if core is not None and core.QThread.currentThread().loopLevel() > 0:
                return True
        except Exception:  # noqa: BLE001 - a Qt that cannot say
            continue
    return False


def _ask_and_make(name: str) -> Optional[Any]:
    """Ask the person at the terminal, and on a typed yes make the identity.
    Returns its signer, or None. The answer is read from the question's own
    way to the terminal (see :func:`_open_terminal`), so the deadline holds."""
    out, fd = sys.stderr, _open_terminal()
    if fd is None:
        return None
    try:
        drop_typed_ahead(fd)  # first: an answer typed once the question shows is kept
        out.write(
            f"No Vouch Protocol identity is saved on this computer, so {_shown(name)} can't "
            "be signed. Create one now and carry on? [y/N] "
        )
        out.flush()
        try:
            answer = read_line(fd, time.monotonic() + ASK_SECONDS)
        except KeyboardInterrupt:  # Ctrl-C stops the program, as it always does
            out.write("\n")
            out.flush()
            raise
        except (EOFError, OSError, ValueError):
            answer = None
    finally:
        os.close(fd)
    if answer is None:  # no answer in time, or the end of the input
        out.write("\n")
        out.flush()
        return None
    if answer.strip().lower() not in ("y", "yes"):  # Enter alone is no
        return None
    return make_identity_now(out)


def make_identity_now(out: Any) -> Optional[Any]:
    """Make and save a new identity in this process, as ``vouch init`` does
    without questions (``vouch.keys.make_identity``): its lock kept in the OS
    vault, else locked with the passphrase ``VOUCH_KEY_PASSPHRASE`` holds;
    with neither, nothing is saved. Return its signer. Later calls in this run sign
    with it too. Says on ``out`` what was saved and which files to back up,
    or why nothing was."""
    from vouch import autosign
    from vouch.signer import Signer

    try:
        km = autosign.KeyManager()  # the keystore the look reads
        if km.list_identities() or km.damaged() is not None or km.file_problem() is not None:
            out.write("An identity was saved meanwhile, so no new one was made.\n")
            out.flush()
            autosign.reset_default_signer()
            return autosign.resolve_signer()
        made = make_identity(None, km)
        keys = made.keys
        signer = Signer(
            private_key=keys.private_key_jwk,
            did=keys.did,
            mldsa44_keypair=keys.mldsa44_keypair(),
            slhdsa128_keypair=keys.slhdsa128_keypair(),
        )
    except Exception as e:  # noqa: BLE001 - nothing to sign with, so the call is refused
        out.write(f"❌ Error saving identity: {e}\n")
        out.flush()
        return None
    files = [str(made.path)] + ([str(made.key_file)] if made.key_file else [])
    both, named = len(files) > 1, " and ".join(files)
    if made.vault:
        kept = f"Its lock is kept in {made.vault}, so it opens here with no passphrase."
    elif made.locked:
        kept = "It is locked with the passphrase in VOUCH_KEY_PASSPHRASE."
    elif both:
        kept = "Only you can read them, and they have no passphrase."
    else:
        kept = "Only you can read it, and it has no passphrase."
    backup = (
        f"A copy of {named} opens only here, for you. To keep a backup, export it once with "
        f"`vouch keys convert --from-keystore {keys.did} --out <file>`."
        if made.vault
        else f"Back up {named}: {'they hold' if both else 'it holds'} this key."
    )
    out.write(f"✅ New identity {keys.did}, saved to {named}.\n{kept}\n{backup}\n")
    out.flush()
    autosign.keep_signer(signer)
    return signer


def offer_identity(name: str, signer: Any = None, parent: Any = None) -> Optional[Any]:
    """For a call to ``name`` that found no identity because none is saved:
    ask the person at this terminal, once in this process, whether to make
    one now. On yes, it is made and its signer returned. None when nobody is
    asked (no terminal, ``CI`` set, a grant, an identity that is saved but
    cannot be used, an event loop on this thread) or the answer is no.

    Raises:
        KeyboardInterrupt: Ctrl-C at the question. The call does not run.
    """
    if not _may_ask(signer, parent) or not _none_saved() or _loop_running():
        return None
    if not _a_person_is_here():
        return None
    if not _ASKED.acquire(blocking=False):
        return None
    try:
        return _ask_and_make(name)
    except Exception:  # noqa: BLE001 - no identity was made, so the call is refused
        return None


async def offer_identity_soon(
    name: str, signer: Any = None, parent: Any = None, wrapper: Any = None
) -> None:
    """The question of :func:`offer_identity` for an async call, asked from a
    thread of its own so the event loop keeps running. The call then looks
    again, and signs with what was made. Under an event loop that is not
    asyncio's, nobody is asked. Nor is anyone asked about a call the tool
    around the signing wrapper ``wrapper`` signed already, which it hands
    over to that wrapper (see :func:`vouch._wrapped.handed_over`)."""
    if not _may_ask(signer, parent) or (wrapper is not None and _wrapped.handed_over(wrapper)):
        return
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:  # trio, curio or another loop: no question
        return
    from vouch.autosign import resolve_signer

    if resolve_signer() is not None or not _none_saved() or not _a_person_is_here():
        return
    if not _ASKED.acquire(blocking=False):
        return
    made = loop.create_future()

    def ask() -> None:
        try:
            result = _ask_and_make(name) is not None
        except BaseException:  # noqa: BLE001 - no is the answer
            result = False
        with contextlib.suppress(RuntimeError):  # the loop has closed
            loop.call_soon_threadsafe(lambda: made.done() or made.set_result(result))

    threading.Thread(target=ask, name="vouch-question", daemon=True).start()
    await made
