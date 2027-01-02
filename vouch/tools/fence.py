"""Fenced launcher: run an agent where it can only reach the files it was given.

The Identity Sidecar pattern keeps private keys out of the model's context: the
agent asks a separate process to sign. That separation is a promise the
operating system has to keep, because the agent runs code as the same user.

``run_fenced`` keeps it on Linux by starting the agent inside a Landlock
ruleset. Landlock is a kernel security module that a process applies to itself,
with no administrator rights. Once applied, the kernel refuses opening,
creating, writing, renaming and removing files outside the listed paths, for
the agent and for every process it starts, for as long as they live. A small
system call filter refuses more of what Landlock does not check (see
``_syscall_filter``), and on Linux 6.12 and newer the fence also keeps signals
and abstract Unix sockets inside it.

    from vouch.tools.fence import FencePolicy, run_fenced

    exit_code = run_fenced(
        ["python", "agent.py"],
        FencePolicy(workspace="./project", read_only=("/data/catalog",)),
    )

What the agent gets:

  - the workspace: read, write, create, delete, rename, execute
  - system runtime folders (``/usr``, ``/lib`` and friends): read and execute
  - a private temporary folder, removed when the agent exits
  - any extra path the caller lists, with the access the caller chose

The Vouch Protocol key store is always outside the fence. A policy that would
expose it is refused before anything runs. Secret-bearing ``VOUCH_*``
environment variables are removed from the agent's environment, and file
descriptors the launcher inherited are closed before the agent starts.

Scope: file access, and local services (Unix sockets) unless the caller
allows them. The network stays open. The launcher refuses to start the agent when the kernel
cannot enforce the fence, unless the caller passes ``allow_unfenced=True``.

Kernel enforcement from a grant: pass ``kernel=plan_kernel(grants)`` (see
:mod:`vouch.tools.kernel_enforce`) and the run adds a second layer. Kernel
programs then enforce the grant's file and connection rules on the agent's
whole process tree, from outside it. Where this machine cannot enforce all of
the grant, the run stops, unless ``require_kernel=False``: then it keeps the
Landlock fence, says plainly what is not enforced, and goes on.
"""

from __future__ import annotations

import ctypes
import errno
import hashlib
import json
import logging
import os
import platform
import re
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Dict, List, Mapping, NoReturn, Optional, Sequence, Set, Tuple

from vouch._paths import path_as_found

logger = logging.getLogger(__name__)

__all__ = [
    "EXIT_CANNOT_START",
    "EXIT_LAUNCHER_ERROR",
    "EXIT_NOT_FOUND",
    "FenceCommandNotFoundError",
    "FenceError",
    "FencePlan",
    "FencePolicy",
    "FenceStartError",
    "FenceUnavailableError",
    "Grant",
    "MAX_LANDLOCK_ABI",
    "landlock_abi",
    "plan_fence",
    "run_fenced",
]

# Exit codes for launcher failures, following env(1) and timeout(1).
EXIT_LAUNCHER_ERROR = 125
EXIT_CANNOT_START = 126
EXIT_NOT_FOUND = 127

# Landlock file-system access rights (include/uapi/linux/landlock.h).
_FS_EXECUTE = 1 << 0
_FS_WRITE_FILE = 1 << 1
_FS_READ_FILE = 1 << 2
_FS_READ_DIR = 1 << 3
_FS_REMOVE_DIR = 1 << 4
_FS_REMOVE_FILE = 1 << 5
_FS_MAKE_CHAR = 1 << 6
_FS_MAKE_DIR = 1 << 7
_FS_MAKE_REG = 1 << 8
_FS_MAKE_SOCK = 1 << 9
_FS_MAKE_FIFO = 1 << 10
_FS_MAKE_BLOCK = 1 << 11
_FS_MAKE_SYM = 1 << 12
_FS_REFER = 1 << 13  # Landlock ABI 2
_FS_TRUNCATE = 1 << 14  # Landlock ABI 3

# The newest Landlock ABI whose file-system rights this module applies. A newer
# kernel is fenced with exactly this set.
MAX_LANDLOCK_ABI = 3

_ABI1_RIGHTS = (1 << 13) - 1

_READ = _FS_READ_FILE | _FS_READ_DIR
_READ_EXECUTE = _READ | _FS_EXECUTE
_READ_WRITE = (
    _READ
    | _FS_WRITE_FILE
    | _FS_REMOVE_DIR
    | _FS_REMOVE_FILE
    | _FS_MAKE_DIR
    | _FS_MAKE_REG
    | _FS_MAKE_SOCK
    | _FS_MAKE_FIFO
    | _FS_MAKE_SYM
    | _FS_REFER
    | _FS_TRUNCATE
)
# Rights the kernel accepts on a rule for a single file (anything else is EINVAL).
_FILE_RIGHTS = _FS_EXECUTE | _FS_WRITE_FILE | _FS_READ_FILE | _FS_TRUNCATE

KIND_WORKSPACE = "workspace"
KIND_READ_WRITE = "read-write"
KIND_READ_EXECUTE = "read-execute"
KIND_READ_ONLY = "read-only"
KIND_TEMP = "temp"
KIND_DEVICE = "device"

_KIND_ACCESS: Dict[str, int] = {
    KIND_WORKSPACE: _READ_WRITE | _FS_EXECUTE,
    KIND_READ_WRITE: _READ_WRITE,
    KIND_READ_EXECUTE: _READ_EXECUTE,
    KIND_READ_ONLY: _READ,
    KIND_TEMP: _READ_WRITE,
    KIND_DEVICE: _FS_READ_FILE | _FS_WRITE_FILE,
}
_WRITABLE_KINDS = frozenset({KIND_WORKSPACE, KIND_READ_WRITE, KIND_TEMP, KIND_DEVICE})

# What an ordinary dynamically linked program needs in order to start.
_SYSTEM_READ_EXECUTE = ("/usr", "/bin", "/sbin", "/lib", "/lib32", "/lib64", "/libx32")
_SYSTEM_READ_ONLY = (
    "/etc/ld.so.cache",
    "/etc/ld.so.conf",
    "/etc/ld.so.conf.d",
    "/etc/alternatives",
    "/etc/ssl",
    "/etc/ca-certificates",
    "/etc/pki",
    "/etc/resolv.conf",
    "/etc/hosts",
    "/etc/nsswitch.conf",
    "/etc/localtime",
    # Who the user is, and which system this is: `whoami`, `ssh`, `id` and
    # Python's venv read these. They hold no secrets (passwords are in
    # /etc/shadow, which stays out).
    "/etc/passwd",
    "/etc/group",
    "/etc/os-release",
    "/etc/debian_version",
    # File types by name: Python's mimetypes, which venv's ensurepip and
    # many web tools load.
    "/etc/mime.types",
    "/dev/zero",
    "/dev/random",
    "/dev/urandom",
)
_SYSTEM_DEVICES = ("/dev/null", "/dev/tty")

# Environment variables named VOUCH_* that carry one of these words hold key
# material or a shared secret, and never reach the fenced process.
_SECRET_MARKERS = ("PRIVATE", "SEED", "SECRET", "TOKEN", "PASSWORD", "PASSPHRASE")
# VOUCH_KEY can hold a private key inline (release 4.0), and
# VOUCH_REPLAY_STORE a Redis URL with a password: neither reaches the agent.
_SECRET_NAMES = frozenset({"VOUCH_KEY", "VOUCH_REPLAY_STORE"})

# Landlock system calls share one number on every architecture that uses the
# generic system call table. Other machines are treated as "cannot enforce".
_SYS_LANDLOCK_CREATE_RULESET = 444
_SYS_LANDLOCK_ADD_RULE = 445
_SYS_LANDLOCK_RESTRICT_SELF = 446
_GENERIC_SYSCALL_MACHINES = frozenset(
    {
        "x86_64",
        "amd64",
        "i386",
        "i486",
        "i586",
        "i686",
        "aarch64",
        "arm64",
        "armv6l",
        "armv7l",
        "armv8l",
        "riscv32",
        "riscv64",
        "ppc",
        "ppc64",
        "ppc64le",
        "s390x",
        "loongarch64",
    }
)
_LANDLOCK_CREATE_RULESET_VERSION = 1
_LANDLOCK_RULE_PATH_BENEATH = 1
# Landlock ABI 6: keep the agent from signalling processes outside its
# Landlock domain and from reaching abstract Unix sockets outside it.
_LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET = 1 << 0
_LANDLOCK_SCOPE_SIGNAL = 1 << 1
_LANDLOCK_SCOPE_ABI = 6
_PR_SET_NO_NEW_PRIVS = 38
_PR_SET_PDEATHSIG = 1
_PR_SET_CHILD_SUBREAPER = 36
_PR_GET_CHILD_SUBREAPER = 37
_PR_SET_SECCOMP = 22
_SECCOMP_MODE_FILTER = 2

_libc_handle: Optional[ctypes.CDLL] = None


class FenceError(Exception):
    """The fence could not be built, or the policy was refused."""


class FenceUnavailableError(FenceError):
    """This machine cannot enforce the fence."""


class FenceCommandNotFoundError(FenceError):
    """The command to run does not exist."""


class FenceStartError(FenceError):
    """The fenced process could not start the command."""


@dataclass(frozen=True)
class FencePolicy:
    """What a fenced process may reach.

    Attributes:
        workspace: Folder the agent works in. Full access, and the agent's
            starting directory.
        read_only: Extra paths the agent may read.
        read_execute: Extra paths the agent may read and execute, for example
            an interpreter installed outside the system folders.
        read_write: Extra paths the agent may read and change.
        protect: Extra paths that must stay outside the fence. The Vouch
            Protocol key store is always protected.
        drop_env: Extra environment variable names to remove from the agent's
            environment.
        system_paths: Grant read and execute on the system runtime folders.
        allow_local_services: Leave the agent able to reach local services
            over Unix sockets (the session bus, an SSH or GPG agent, Docker),
            and keep ``SSH_AUTH_SOCK``, ``DBUS_SESSION_BUS_ADDRESS`` and
            ``GPG_AGENT_INFO`` in its environment. Off by default: a local
            service such as ``systemd --user`` can run commands outside the
            fence on the agent's behalf. Not available with a grant.
    """

    workspace: str = "."
    read_only: Tuple[str, ...] = ()
    read_execute: Tuple[str, ...] = ()
    read_write: Tuple[str, ...] = ()
    protect: Tuple[str, ...] = ()
    drop_env: Tuple[str, ...] = ()
    system_paths: bool = True
    allow_local_services: bool = False
    # Read-and-run paths already checked as real paths (vouch job's Python
    # folders): opened exactly as they are, never resolved again.
    _checked_read_execute: Tuple[str, ...] = field(default=(), repr=False)


@dataclass(frozen=True)
class Grant:
    """One path inside the fence.

    Attributes:
        path: The real path, with symbolic links resolved.
        kind: One of the ``KIND_*`` names.
        is_dir: Whether the path is a directory.
        access: The Landlock access mask applied to it (0 when not fenced).
    """

    path: str
    kind: str
    is_dir: bool
    access: int


@dataclass(frozen=True)
class FencePlan:
    """The fence that a run applies, resolved against this machine."""

    fenced: bool
    landlock_abi_kernel: int
    landlock_abi_used: int
    workspace: str
    grants: Tuple[Grant, ...]
    protected: Tuple[str, ...]
    executable: str
    executable_sha256: str
    argument_count: int
    dropped_env: Tuple[str, ...]

    def to_dict(self) -> Dict[str, Any]:
        """Return the plan as a JSON-ready report."""
        return {
            "type": "FenceReport",
            "version": 1,
            "fenced": self.fenced,
            "mechanism": "landlock" if self.fenced else "none",
            "covers": ["filesystem"] if self.fenced else [],
            "landlockAbi": {"kernel": self.landlock_abi_kernel, "used": self.landlock_abi_used},
            "noNewPrivileges": self.fenced,
            "workspace": self.workspace,
            "paths": [
                {"path": grant.path, "access": grant.kind, "directory": grant.is_dir}
                for grant in self.grants
            ],
            "protected": list(self.protected),
            "droppedEnvironment": list(self.dropped_env),
            "executable": {"path": self.executable, "sha256": self.executable_sha256},
            "argumentCount": self.argument_count,
            "host": {
                "system": platform.system(),
                "release": platform.release(),
                "machine": platform.machine(),
            },
        }


@dataclass
class _Prepared:
    """A grant plus the open handle the kernel rule is bound to."""

    grant: Grant
    fd: Optional[int]


# --------------------------------------------------------------------------
# Kernel interface
# --------------------------------------------------------------------------


def _libc() -> ctypes.CDLL:
    global _libc_handle
    if _libc_handle is None:
        handle = ctypes.CDLL(None, use_errno=True)
        handle.syscall.restype = ctypes.c_long
        _libc_handle = handle
    return _libc_handle


def _syscall(number: int, *args: Any) -> int:
    """Make a raw system call and raise ``OSError`` on failure."""
    libc = _libc()
    ctypes.set_errno(0)
    result = libc.syscall(ctypes.c_long(number), *args)
    if result < 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))
    return int(result)


def _platform_can_fence() -> bool:
    return sys.platform.startswith("linux") and platform.machine() in _GENERIC_SYSCALL_MACHINES


def landlock_abi() -> int:
    """Return the kernel's Landlock ABI version, or 0 when it cannot be used.

    Every failure to ask the kernel counts as "cannot be used", which makes
    ``run_fenced`` refuse to start the agent by default.
    """
    if not _platform_can_fence():
        return 0
    try:
        return _syscall(
            _SYS_LANDLOCK_CREATE_RULESET,
            ctypes.c_void_p(None),
            ctypes.c_size_t(0),
            ctypes.c_uint(_LANDLOCK_CREATE_RULESET_VERSION),
        )
    except OSError:
        return 0


def _handled_access(abi: int) -> int:
    """Return every file-system right the fence governs at this ABI."""
    if abi <= 0:
        return 0
    handled = _ABI1_RIGHTS
    if abi >= 2:
        handled |= _FS_REFER
    if abi >= 3:
        handled |= _FS_TRUNCATE
    return handled


def _grant_access(kind: str, is_dir: bool, abi: int) -> int:
    """Return the access mask for one grant, limited to what the kernel accepts."""
    access = _KIND_ACCESS[kind] & _handled_access(abi)
    if not is_dir:
        access &= _FILE_RIGHTS
    return access


def _ruleset_attr(abi: int, scoped: int) -> bytes:
    """The ruleset attribute: the file-system rights it handles and, from
    Landlock ABI 6, the scopes it closes (``scoped`` is 0 otherwise)."""
    if scoped:
        return struct.pack("=QQQ", _handled_access(abi), 0, scoped)
    return struct.pack("=Q", _handled_access(abi))


def _build_ruleset(prepared: Sequence[_Prepared], abi: int, scoped: int = 0) -> int:
    """Create a Landlock ruleset holding every grant and return its handle."""
    attr = _ruleset_attr(abi, scoped)
    attr_buf = ctypes.create_string_buffer(attr, len(attr))
    try:
        ruleset_fd = _syscall(
            _SYS_LANDLOCK_CREATE_RULESET,
            ctypes.cast(attr_buf, ctypes.c_void_p),
            ctypes.c_size_t(len(attr)),
            ctypes.c_uint(0),
        )
    except OSError as exc:
        raise FenceError("the kernel refused to create the fence: %s" % exc.strerror)
    try:
        for item in prepared:
            if item.fd is None or item.grant.access == 0:
                continue
            rule = struct.pack("=Qi", item.grant.access, item.fd)
            rule_buf = ctypes.create_string_buffer(rule, len(rule))
            try:
                _syscall(
                    _SYS_LANDLOCK_ADD_RULE,
                    ctypes.c_int(ruleset_fd),
                    ctypes.c_uint(_LANDLOCK_RULE_PATH_BENEATH),
                    ctypes.cast(rule_buf, ctypes.c_void_p),
                    ctypes.c_uint(0),
                )
            except OSError as exc:
                raise FenceError(
                    "the kernel refused the rule for %r: %s" % (item.grant.path, exc.strerror)
                )
    except BaseException:
        os.close(ruleset_fd)
        raise
    return ruleset_fd


def _restrict_self(ruleset_fd: int) -> None:
    """Apply the ruleset to the calling process. There is no way back."""
    libc = _libc()
    ctypes.set_errno(0)
    result = libc.prctl(
        ctypes.c_int(_PR_SET_NO_NEW_PRIVS),
        ctypes.c_ulong(1),
        ctypes.c_ulong(0),
        ctypes.c_ulong(0),
        ctypes.c_ulong(0),
    )
    if result != 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))
    _syscall(_SYS_LANDLOCK_RESTRICT_SELF, ctypes.c_int(ruleset_fd), ctypes.c_uint(0))


# --------------------------------------------------------------------------
# System call filter (runs with a grant)
# --------------------------------------------------------------------------

# Classic BPF, as seccomp runs it.
_BPF_LD_W_ABS = 0x20
_BPF_JEQ_K = 0x15
_BPF_JGE_K = 0x35
_BPF_AND_K = 0x54
_BPF_RET_K = 0x06
_SECCOMP_RET_ALLOW = 0x7FFF0000
_SECCOMP_RET_ERRNO = 0x00050000
_X32_SYSCALL_BIT = 0x40000000

_AF_UNIX = 1
_AF_INET = 2
_AF_INET6 = 10
_AF_NETLINK = 16
_SOCK_STREAM = 1
_SOCK_DGRAM = 2
_SOCK_SEQPACKET = 5
_IPPROTO_TCP = 6
_IPPROTO_UDP = 17
_IPPROTO_MPTCP = 262
_F_SETFL = 4
_F_SETOWN = 8
_F_SETSIG = 10
_F_SETOWN_EX = 15
_O_ASYNC = 0o20000
_FIOASYNC = 0x5452
_FIOSETOWN = 0x8901
_SIOCSPGRP = 0x8902
_PRIO_PROCESS = 0
_IOPRIO_WHO_PROCESS = 1

# File controls that change a file through any descriptor, even one opened
# only for reading, or that make or remove a btrfs or bcachefs subvolume
# without the folder checks Landlock and the kernel rules make. The same
# list as ioctl_refused in ebpf/bpf/enforcer.bpf.c (x86-64 and 64-bit Arm).
_FILE_IOCTLS = (
    0x40086602,  # FS_IOC_SETFLAGS
    0x40046602,  # FS_IOC32_SETFLAGS
    0x401C5820,  # FS_IOC_FSSETXATTR
    0x40087602,  # FS_IOC_SETVERSION
    0x40047602,  # FS_IOC32_SETVERSION
    0x40086604,  # EXT4_IOC_SETVERSION
    0x40046604,  # EXT4_IOC32_SETVERSION
    0x40806685,  # FS_IOC_ENABLE_VERITY
    0x800C6613,  # FS_IOC_SET_ENCRYPTION_POLICY
    0x50009401,  # BTRFS_IOC_SNAP_CREATE
    0x50009417,  # BTRFS_IOC_SNAP_CREATE_V2
    0x5000940E,  # BTRFS_IOC_SUBVOL_CREATE
    0x50009418,  # BTRFS_IOC_SUBVOL_CREATE_V2
    0x5000940F,  # BTRFS_IOC_SNAP_DESTROY
    0x5000943F,  # BTRFS_IOC_SNAP_DESTROY_V2
    0x4008941A,  # BTRFS_IOC_SUBVOL_SETFLAGS
    0xC0C89425,  # BTRFS_IOC_SET_RECEIVED_SUBVOL
    0xC0C09425,  # BTRFS_IOC_SET_RECEIVED_SUBVOL_32
    0x4020BC10,  # BCH_IOCTL_SUBVOLUME_CREATE
    0x4020BC11,  # BCH_IOCTL_SUBVOLUME_DESTROY
    0x8008BC40,  # BCHFS_IOC_REINHERIT_ATTRS
    0xC0506617,  # FS_IOC_ADD_ENCRYPTION_KEY
    0xC0406618,  # FS_IOC_REMOVE_ENCRYPTION_KEY
    0xC0406619,  # FS_IOC_REMOVE_ENCRYPTION_KEY_ALL_USERS
)

_RLIMIT_CORE = 4

# (audit architecture, system call numbers) for the machines the filter is
# written for.
_FILTER_ARCH: Dict[str, Tuple[int, Dict[str, Any]]] = {
    "x86_64": (
        0xC000003E,
        {
            "socket": 41,
            "socketpair": 53,
            "listen": 50,
            "fcntl": 72,
            "ioctl": 16,
            "io_uring_setup": 425,
            "prlimit64": 302,
            "setrlimit": 160,
            "setpriority": 141,
            "ioprio_set": 251,
            "sched_setparam": 142,
            "sched_setscheduler": 144,
            "sched_setaffinity": 203,
            "sched_setattr": 314,
            "file_setattr": 469,
            "fanotify_init": 300,
            # Signals and process handles, kept away from the launcher.
            "kill": 62,
            "tkill": 200,
            "tgkill": 234,
            "rt_sigqueueinfo": 129,
            "rt_tgsigqueueinfo": 297,
            "pidfd_open": 434,
            "pidfd_send_signal": 424,
            # System V IPC and the kernel keyring.
            "shared": (29, 30, 31, 64, 65, 66, 67, 68, 69, 70, 71, 220, 248, 249, 250)
            # POSIX message queues.
            + (240, 241, 242, 243, 244, 245),
            # Changing a file's owner, which Landlock does not check.
            "owner": (92, 93, 94, 260),
            # Setting and removing extended attributes, which Landlock does
            # not check either.
            "xattr": (188, 189, 190, 197, 198, 199, 463, 466),
            # Changing a file's mode and times by path.
            "mode_times": (90, 268, 452, 132, 235, 261),
            "utimensat": 280,
        },
    ),
    "aarch64": (
        0xC00000B7,
        {
            "socket": 198,
            "socketpair": 199,
            "listen": 201,
            "fcntl": 25,
            "ioctl": 29,
            "io_uring_setup": 425,
            "prlimit64": 261,
            "setrlimit": 164,
            "setpriority": 140,
            "ioprio_set": 30,
            "sched_setparam": 118,
            "sched_setscheduler": 119,
            "sched_setaffinity": 122,
            "sched_setattr": 274,
            "file_setattr": 469,
            "fanotify_init": 262,
            # Signals and process handles, kept away from the launcher.
            "kill": 129,
            "tkill": 130,
            "tgkill": 131,
            "rt_sigqueueinfo": 138,
            "rt_tgsigqueueinfo": 240,
            "pidfd_open": 434,
            "pidfd_send_signal": 424,
            # System V IPC and the kernel keyring.
            "shared": tuple(range(186, 198))
            + (217, 218, 219)
            # POSIX message queues.
            + tuple(range(180, 186)),
            # Changing a file's owner, which Landlock does not check.
            "owner": (54, 55),
            # Setting and removing extended attributes, which Landlock does
            # not check either.
            "xattr": (5, 6, 7, 14, 15, 16, 463, 466),
            # Changing a file's mode and times by path.
            "mode_times": (53, 452),
            "utimensat": 88,
        },
    ),
}
_FILTER_ARCH["amd64"] = _FILTER_ARCH["x86_64"]
_FILTER_ARCH["arm64"] = _FILTER_ARCH["aarch64"]


class _Filter:
    """A small assembler for a seccomp program with forward jumps by label."""

    def __init__(self) -> None:
        self.code: List[Tuple[int, Any, Any, int]] = []
        self.labels: Dict[str, int] = {}

    def load(self, offset: int) -> None:
        self.code.append((_BPF_LD_W_ABS, 0, 0, offset))

    def load_arg(self, index: int) -> None:
        # The low 32 bits of a 64-bit argument (little-endian machines).
        self.load(16 + 8 * index)

    def load_arg_high(self, index: int) -> None:
        # The high 32 bits of a 64-bit argument (little-endian machines).
        self.load(16 + 8 * index + 4)

    def mask(self, value: int) -> None:
        self.code.append((_BPF_AND_K, 0, 0, value))

    def jeq(self, value: int, then: str, otherwise: Optional[str] = None) -> None:
        self.code.append((_BPF_JEQ_K, then, otherwise, value))

    def jge(self, value: int, then: str) -> None:
        self.code.append((_BPF_JGE_K, then, None, value))

    def ret(self, value: int) -> None:
        self.code.append((_BPF_RET_K, 0, 0, value))

    def label(self, name: str) -> None:
        self.labels[name] = len(self.code)

    def _offset(self, at: int, target: Any) -> int:
        if target is None or target == 0:
            return 0
        return self.labels[target] - at - 1

    def assemble(self) -> bytes:
        out = []
        for at, (op, jt, jf, k) in enumerate(self.code):
            out.append(struct.pack("=HBBI", op, self._offset(at, jt), self._offset(at, jf), k))
        return b"".join(out)


def _syscall_filter(
    fallback: bool,
    grant: bool = True,
    local_services: bool = False,
    launcher: Optional[Tuple[int, int]] = None,
    supervisor: Optional[int] = None,
    core_limit: bool = False,
) -> Optional[bytes]:
    """The seccomp program for a fenced agent, or None when this machine is
    not one the filter is written for.

    Landlock checks opening, creating, writing, renaming and removing files.
    This filter refuses more of what it does not check.

    Always: system calls from another architecture are refused (so 32-bit
    programs do not run), and so are the file controls in ``_FILE_IOCTLS``:
    changing a file's flags, version number, project id or encryption, or
    turning on fs-verity, through any descriptor, adding or removing a file
    system encryption key (fscrypt), and making, snapshotting, removing or
    changing a btrfs or bcachefs subvolume. ``file_setattr`` (Linux 6.17),
    which changes a file's extended flags and project id by path, is refused
    too. So are System V shared memory, semaphores and message queues, POSIX
    message queues (``mq_*``), and the kernel keyring (``add_key``,
    ``request_key``, ``keyctl``): they are not files, Landlock does not see
    them, and other processes of the user keep data and secrets there.

    In every mode, grant mode included, changing a file's owner or group
    (``chown``, ``fchown``, ``lchown`` and ``fchownat``) is refused. No
    agent needs it, and Landlock does not check it.

    Where Landlock alone governs files (without ``grant``, or with
    ``fallback``): setting or removing extended attributes (and so ACLs) in
    every form is refused, and so is io_uring, which can set extended
    attributes past this filter.

    Without ``grant``: Unix sockets other than connected pairs are refused
    (``socket`` with ``AF_UNIX``, and ``socketpair`` other than an
    ``AF_UNIX`` stream or sequenced pair), so the agent cannot ask a local
    service such as ``systemd --user`` to act outside the fence, unless
    ``local_services``. Changing a file's mode and times stays allowed, by
    path too: build tools, git and archivers need it.

    With ``fallback``: changing a file's mode and times by path is refused
    as well: ``chmod``, ``fchmodat`` and ``fchmodat2``, ``utime``,
    ``utimes``, ``futimesat``, and ``utimensat`` with a path (with no path,
    which is ``futimens`` on a file the agent opened, it passes). ``fchmod``
    on a file the agent opened passes.

    In every mode, signal-driven I/O is refused: turning it on (``F_SETFL``
    with ``O_ASYNC``, ``FIOASYNC``), choosing its signal (``F_SETSIG``) and
    choosing who gets the signals (``F_SETOWN``, ``F_SETOWN_EX``,
    ``FIOSETOWN``, ``SIOCSPGRP``). The kernel would send any signal the
    agent picks, SIGKILL included, to any process it names, or on a
    terminal to the terminal's foreground job.

    With ``launcher`` (its process id and process group id) and
    ``supervisor`` (the run's supervisor, in a process group of its own),
    given when the agent does not run in a PID namespace of its own (from
    there it cannot name either):
    the agent cannot signal either (``kill``, ``tgkill``,
    ``rt_sigqueueinfo``, ``rt_tgsigqueueinfo`` naming it, its process group,
    or every process with -1), nor take a handle to it (``pidfd_open``);
    ``tkill``, which names a single thread, and ``pidfd_send_signal`` are
    refused outright. The supervisor stops whatever the agent leaves running
    when it ends, so the agent must not stop it, or the launcher, first.

    In every mode, the agent changes resource limits, nice value, disk
    priority and scheduling only for itself, named as process 0:
    ``prlimit64`` that sets a limit of another process, ``setpriority`` and
    ``ioprio_set`` for anything but process 0, and ``sched_setparam``,
    ``sched_setscheduler``, ``sched_setattr`` and ``sched_setaffinity`` for
    anything but process 0 are refused. Reading another process's limits
    passes. A limit of 0 open files on the supervisor would blind its sweep;
    a CPU limit on the launcher would end it before its checks.

    With ``core_limit`` (a grant with two-of-three breaker labels), the
    core dump size limit the launcher set cannot be changed: ``setrlimit``
    and ``prlimit64`` that set ``RLIMIT_CORE`` are refused, and reading it
    passes. A core dump would carry the agent's memory out of its tree.

    With ``fallback`` as well (the kernel does not run BPF security
    programs, so the kernel's own socket and process checks are not loaded):
    only TCP, UDP and routing netlink sockets may be made; Unix sockets only
    in connected pairs (``socketpair``, stream or sequenced), so the agent
    cannot reach a local service such as the session bus; ``listen`` and
    io_uring, which could make sockets past this filter, are refused.
    ``fanotify_init``
    is refused, so the agent cannot watch for the names of files in folders
    the fence does not let it read (``inotify`` still can).
    """
    arch = _FILTER_ARCH.get(platform.machine())
    if not sys.platform.startswith("linux") or arch is None:
        return None
    fallback = fallback and grant
    landlock_only = fallback or not grant
    audit_arch, nr = arch
    deny = _SECCOMP_RET_ERRNO | errno.EPERM
    f = _Filter()
    f.load(4)  # arch
    f.jeq(audit_arch, "native", "deny")
    f.label("native")
    f.load(0)  # system call number
    if audit_arch == 0xC000003E:
        f.jge(_X32_SYSCALL_BIT, "deny")
    f.jeq(nr["ioctl"], "ioctl")
    f.jeq(nr["file_setattr"], "deny")
    for number in nr["shared"]:
        f.jeq(number, "deny")
    if launcher is not None:
        f.jeq(nr["kill"], "kill")
        for name in ("tgkill", "rt_sigqueueinfo", "rt_tgsigqueueinfo", "pidfd_open"):
            f.jeq(nr[name], "launcher_pid")
        # tkill names a thread, which could be one of the launcher's.
        f.jeq(nr["tkill"], "deny")
        f.jeq(nr["pidfd_send_signal"], "deny")
    # Changing a file's owner: in every mode. No agent needs it, and the
    # kernel programs would judge it only against the grant's write rules.
    for number in nr["owner"]:
        f.jeq(number, "deny")
    if landlock_only:
        for number in nr["xattr"]:
            f.jeq(number, "deny")
        f.jeq(nr["io_uring_setup"], "deny")
    if fallback:
        for number in nr["mode_times"]:
            f.jeq(number, "deny")
        f.jeq(nr["utimensat"], "utimensat")
    if not grant and not local_services:
        f.jeq(nr["socket"], "plain_socket")
        f.jeq(nr["socketpair"], "socketpair")
    f.jeq(nr["fcntl"], "fcntl")
    if core_limit:
        f.jeq(nr["setrlimit"], "setrlimit")
    # Another process's limits, priority and scheduling: in every mode.
    f.jeq(nr["prlimit64"], "prlimit")
    f.jeq(nr["setpriority"], "setpriority")
    f.jeq(nr["ioprio_set"], "ioprio")
    for name in ("sched_setparam", "sched_setscheduler", "sched_setattr", "sched_setaffinity"):
        f.jeq(nr[name], "self")
    if fallback:
        f.jeq(nr["fanotify_init"], "deny")
        f.jeq(nr["socket"], "socket")
        f.jeq(nr["socketpair"], "socketpair")
        f.jeq(nr["listen"], "deny")
    f.ret(_SECCOMP_RET_ALLOW)

    f.label("ioctl")
    f.load_arg(1)
    for cmd in _FILE_IOCTLS:
        f.jeq(cmd, "deny")
    f.jeq(_FIOASYNC, "deny")
    f.jeq(_FIOSETOWN, "deny")
    f.jeq(_SIOCSPGRP, "deny")
    f.ret(_SECCOMP_RET_ALLOW)

    if launcher is not None:
        launcher_pid, launcher_pgid = launcher
        # kill(pid, sig): not the launcher, its process group, or everyone.
        f.label("kill")
        f.load_arg(0)
        f.jeq(0xFFFFFFFF, "deny")
        f.jeq((-launcher_pgid) & 0xFFFFFFFF, "deny")
        f.jeq((-launcher_pid) & 0xFFFFFFFF, "deny")
        if supervisor is not None:
            f.jeq((-supervisor) & 0xFFFFFFFF, "deny")
            f.jeq(supervisor, "deny")
        f.jeq(launcher_pid, "deny", "allow")
        # The others name one process (or thread group) first.
        f.label("launcher_pid")
        f.load_arg(0)
        if supervisor is not None:
            f.jeq(supervisor, "deny")
        f.jeq(launcher_pid, "deny", "allow")

    if not grant and not local_services:
        # socket(family, ...): anything but a Unix socket.
        f.label("plain_socket")
        f.load_arg(0)
        f.jeq(_AF_UNIX, "deny", "allow")

    if fallback or (not grant and not local_services):
        f.label("socketpair")
        f.load_arg(0)
        f.jeq(_AF_UNIX, "pair", "deny")
        f.label("pair")
        f.load_arg(1)
        f.mask(0xF)
        f.jeq(_SOCK_STREAM, "allow")
        f.jeq(_SOCK_SEQPACKET, "allow", "deny")

    if fallback:
        # utimensat(dirfd, path, times, flags): with no path (all 64 bits
        # zero) it is futimens() on a file the agent opened.
        f.label("utimensat")
        f.load_arg(1)
        f.jeq(0, "utimensat_high", "deny")
        f.label("utimensat_high")
        f.load_arg_high(1)
        f.jeq(0, "allow", "deny")

    # Signal-driven I/O: the kernel would signal whoever F_SETOWN names,
    # with the signal F_SETSIG picks, the launcher included.
    f.label("fcntl")
    f.load_arg(1)
    f.jeq(_F_SETOWN, "deny")
    f.jeq(_F_SETOWN_EX, "deny")
    f.jeq(_F_SETSIG, "deny")
    f.jeq(_F_SETFL, "setfl")
    f.ret(_SECCOMP_RET_ALLOW)
    f.label("setfl")
    f.load_arg(2)
    f.mask(_O_ASYNC)
    f.jeq(_O_ASYNC, "deny")
    f.ret(_SECCOMP_RET_ALLOW)

    if fallback:
        f.label("socket")
        f.load_arg(0)
        f.jeq(_AF_INET, "inet")
        f.jeq(_AF_INET6, "inet")
        f.jeq(_AF_NETLINK, "netlink", "deny")
        f.label("inet")
        f.load_arg(1)
        f.mask(0xF)
        f.jeq(_SOCK_STREAM, "stream")
        f.jeq(_SOCK_DGRAM, "dgram", "deny")
        f.label("stream")
        f.load_arg(2)
        f.jeq(0, "allow")
        f.jeq(_IPPROTO_TCP, "allow")
        f.jeq(_IPPROTO_MPTCP, "allow", "deny")
        f.label("dgram")
        f.load_arg(2)
        f.jeq(0, "allow")
        f.jeq(_IPPROTO_UDP, "allow", "deny")
        f.label("netlink")
        f.load_arg(2)
        f.jeq(0, "allow", "deny")  # NETLINK_ROUTE

    # prlimit64(pid, resource, new_limit, old_limit): another process's
    # limits may be read (new_limit NULL, all 64 bits), not set.
    f.label("prlimit")
    if core_limit:
        f.load_arg(1)
        f.jeq(_RLIMIT_CORE, "prlimit_core")
    f.load_arg(0)
    f.jeq(0, "allow")
    f.load_arg(2)
    f.jeq(0, "prlimit_high", "deny")
    f.label("prlimit_high")
    f.load_arg_high(2)
    f.jeq(0, "allow", "deny")
    if core_limit:
        # RLIMIT_CORE may be read (new_limit NULL), never set.
        f.label("prlimit_core")
        f.load_arg(2)
        f.jeq(0, "prlimit_core_high", "deny")
        f.label("prlimit_core_high")
        f.load_arg_high(2)
        f.jeq(0, "allow", "deny")
        f.label("setrlimit")
        f.load_arg(0)
        f.jeq(_RLIMIT_CORE, "deny", "allow")
    # setpriority(which, who, ...) and ioprio_set(which, who, ...): one
    # process, and that process is the caller (who 0).
    f.label("setpriority")
    f.load_arg(0)
    f.jeq(_PRIO_PROCESS, "who", "deny")
    f.label("ioprio")
    f.load_arg(0)
    f.jeq(_IOPRIO_WHO_PROCESS, "who", "deny")
    f.label("who")
    f.load_arg(1)
    f.jeq(0, "allow", "deny")
    # sched_*(pid, ...): the caller only (pid 0).
    f.label("self")
    f.load_arg(0)
    f.jeq(0, "allow", "deny")

    f.label("allow")
    f.ret(_SECCOMP_RET_ALLOW)
    f.label("deny")
    f.ret(deny)
    return f.assemble()


def _apply_filter(program: bytes) -> None:
    """Install a seccomp program on the calling process. There is no way back."""

    class _SockFprog(ctypes.Structure):
        _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]

    libc = _libc()
    buf = ctypes.create_string_buffer(program, len(program))
    prog = _SockFprog(len(program) // 8, ctypes.cast(buf, ctypes.c_void_p))
    for option, arg in (
        (_PR_SET_NO_NEW_PRIVS, ctypes.c_ulong(1)),
        (_PR_SET_SECCOMP, ctypes.c_ulong(_SECCOMP_MODE_FILTER)),
    ):
        ctypes.set_errno(0)
        extra = ctypes.byref(prog) if option == _PR_SET_SECCOMP else ctypes.c_ulong(0)
        result = libc.prctl(ctypes.c_int(option), arg, extra, ctypes.c_ulong(0), ctypes.c_ulong(0))
        if result != 0:
            code = ctypes.get_errno()
            raise OSError(code, os.strerror(code))


# --------------------------------------------------------------------------
# Policy resolution
# --------------------------------------------------------------------------


def _is_within(child: str, parent: str) -> bool:
    """True when ``child`` is ``parent`` or sits beneath it."""
    if child == parent:
        return True
    prefix = parent if parent.endswith(os.sep) else parent + os.sep
    return child.startswith(prefix)


def _overlaps(first: str, second: str) -> bool:
    return _is_within(first, second) or _is_within(second, first)


def _protected_paths(
    policy: FencePolicy, environ: Optional[Mapping[str, str]] = None
) -> Tuple[str, ...]:
    """Return the real paths that must stay outside the fence, also those that
    ``environ`` (the launch's own settings) names."""
    # Keep in step with vouch.keys.VOUCH_DIR and vouch.cli.PRIVATE_KEY_PATH.
    there = os.path.realpath(os.path.expanduser(policy.workspace))
    resolved = [os.path.realpath(os.path.expanduser(path)) for path in policy.protect]
    for env in (os.environ, environ):
        if env is None:
            continue
        home = env.get("HOME") or os.path.expanduser("~")

        def real(path: str, start: str = "", home: str = home) -> str:
            path = home + path[1:] if path == "~" or path.startswith("~/") else path
            return os.path.realpath(os.path.join(start, os.path.expanduser(path)))

        candidates = [os.path.join("~", ".ssh", "vouch_signing")]
        for folder in (os.path.join("~", ".vouch"), (env.get("VOUCH_DIR") or "").strip()):
            # Each may be a link to somewhere else.
            candidates += [
                os.path.join(folder, part) for part in ("", "keys", "keyfiles") if folder
            ]
        # The agent reads a relative path from the workspace. Where its own
        # settings lead, it may have a home of its own, with no key in it.
        found = [real(path) for path in candidates]
        resolved += found if env is os.environ else filter(_holds_something, found)
        resolved += filter(_holds_something, (real(path, there) for path in candidates))
        key = (env.get("VOUCH_KEY") or "").strip()
        if key:
            resolved += filter(os.path.isfile, (real(key), real(key, there)))
    return tuple(dict.fromkeys(resolved))


def _holds_something(path: str) -> bool:
    """Whether a file is there, or in the key folder that is there. Whoever
    looks for an identity makes that folder, so an empty one says nothing."""
    if not os.path.isdir(path):
        return os.path.lexists(path)
    for folder in (path, os.path.join(path, "keys"), os.path.join(path, "keyfiles")):
        try:
            with os.scandir(folder) as entries:
                if any(not entry.is_dir() for entry in entries):
                    return True
        except FileNotFoundError:
            continue
        except OSError:  # one that this user may not look into
            return True
    return False


def _fd_real_path(fd: int, fallback: str) -> str:
    """Return the real path of an open handle, as the kernel sees it."""
    try:
        return os.readlink("/proc/self/fd/%d" % fd)
    except OSError:
        return os.path.realpath(fallback)


def _real_paths(paths: Sequence[str]) -> Tuple[str, ...]:
    """Each of ``paths`` as its real path, with ``~`` and every link resolved.
    A path that is not there is left as it was, for the fence to refuse by
    name."""
    out: List[str] = []
    for path in paths:
        expanded = os.path.expanduser(path)
        out.append(os.path.realpath(expanded) if os.path.lexists(expanded) else path)
    return tuple(out)


def _open_with_no_links(path: str) -> int:
    """Open ``path`` as an ``O_PATH`` handle one step at a time from ``/``,
    following no link. So the handle is exactly the path named, whatever is
    changed on the way while it is opened.

    Raises:
      FenceError: a step of the path is a link (or turned into one).
      OSError: a step is not there.
    """
    o_path = os.O_PATH  # type: ignore[attr-defined]
    fd = os.open("/", o_path | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for step in [p for p in os.path.normpath(path).split(os.sep) if p]:
            following = os.open(step, o_path | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            os.close(fd)
            fd = following
            if stat.S_ISLNK(os.fstat(fd).st_mode):
                raise FenceError(
                    "path %r has a link in it, or one was put in its place while the fence was "
                    "set up, so it is not opened; give its real path (%s)"
                    % (path, os.path.realpath(path))
                )
    except BaseException:
        os.close(fd)
        raise
    return fd


def _open_grant(
    path: str, kind: str, required: bool, abi: int, exact: bool = False
) -> Optional[_Prepared]:
    """Resolve one requested path into a grant bound to an open handle.

    The handle is what the kernel rule attaches to, and the protected-path
    check runs on that same handle's real path, so the path checked and the
    path granted are the same object. ``exact`` is for a read-and-run path
    the caller gave: it is opened with no link followed, and must open as
    itself.
    """
    fd: Optional[int] = None
    try:
        expanded = path_as_found(os.path.expanduser(path))
        o_path = getattr(os, "O_PATH", None)
        if o_path is not None and exact:
            # A path the caller checked as a real path: opened with no link
            # followed, and it must still be that path.
            fd = _open_with_no_links(os.path.abspath(expanded))
            mode = os.fstat(fd).st_mode
            real = _fd_real_path(fd, expanded)
            if real != os.path.normpath(os.path.abspath(expanded)):
                os.close(fd)
                raise FenceError(
                    "path %r opened as %s, not as itself, so it is not opened" % (path, real)
                )
        elif o_path is not None:
            fd = os.open(expanded, o_path | os.O_CLOEXEC)
            mode = os.fstat(fd).st_mode
            real = _fd_real_path(fd, expanded)
        else:
            mode = os.stat(expanded).st_mode
            real = os.path.realpath(expanded)
    except (OSError, ValueError) as exc:
        if fd is not None:
            os.close(fd)
        if not required:
            return None
        reason = exc.strerror if isinstance(exc, OSError) and exc.strerror else str(exc)
        raise FenceError("cannot use path %r: %s" % (path, reason))
    is_dir = stat.S_ISDIR(mode)
    grant = Grant(path=real, kind=kind, is_dir=is_dir, access=_grant_access(kind, is_dir, abi))
    return _Prepared(grant=grant, fd=fd)


def _close_prepared(prepared: Sequence[_Prepared]) -> None:
    for item in prepared:
        if item.fd is not None:
            os.close(item.fd)
            item.fd = None


def _prepare(
    policy: FencePolicy, abi: int, temp_dir: Optional[str], environ: Mapping[str, str]
) -> List[_Prepared]:
    """Resolve the policy into grants, refusing any that expose a protected path."""
    # (path, kind, required, exact): see _open_grant.
    requests: List[Tuple[str, str, bool, bool]] = [(policy.workspace, KIND_WORKSPACE, True, False)]
    if temp_dir is not None:
        requests.append((temp_dir, KIND_TEMP, True, False))
    requests.extend((path, KIND_READ_WRITE, True, False) for path in policy.read_write)
    # Each read-and-run path is resolved once, here, and then opened with no
    # link followed: a link put in its place after this is refused.
    requests.extend(
        (path, KIND_READ_EXECUTE, True, True) for path in _real_paths(policy.read_execute)
    )
    requests.extend((path, KIND_READ_EXECUTE, True, True) for path in policy._checked_read_execute)
    requests.extend((path, KIND_READ_ONLY, True, False) for path in policy.read_only)
    if policy.system_paths:
        requests.extend((path, KIND_READ_EXECUTE, False, False) for path in _SYSTEM_READ_EXECUTE)
        requests.extend((path, KIND_READ_ONLY, False, False) for path in _SYSTEM_READ_ONLY)
        requests.extend((path, KIND_DEVICE, False, False) for path in _SYSTEM_DEVICES)

    protected = _protected_paths(policy, environ)
    prepared: List[_Prepared] = []
    try:
        for path, kind, required, exact in requests:
            item = _open_grant(path, kind, required, abi, exact)
            if item is None:
                continue
            prepared.append(item)
            for secret in protected:
                if _is_within(item.grant.path, secret) and item.grant.path != secret:
                    raise FenceError(
                        "path %r is inside %s, which always stays outside the fence; choose a "
                        "folder that is not in there" % (path, secret)
                    )
                if _overlaps(item.grant.path, secret):
                    raise FenceError(
                        "path %r would put %s inside the fence, where the agent can read it; "
                        "choose a narrower path, or keep it somewhere else" % (path, secret)
                    )
            if kind == KIND_WORKSPACE and not item.grant.is_dir:
                raise FenceError("workspace %r is not a directory" % path)
    except BaseException:
        _close_prepared(prepared)
        raise
    return prepared


# Where the agent would find local services that act for the user outside the
# fence. Removed from its environment unless the caller allows local services.
_LOCAL_SERVICE_ENV = ("SSH_AUTH_SOCK", "DBUS_SESSION_BUS_ADDRESS", "GPG_AGENT_INFO")


def _is_vouch_secret(name: str) -> bool:
    upper = name.upper()
    if upper in _SECRET_NAMES:
        return True
    return upper.startswith("VOUCH_") and any(marker in upper for marker in _SECRET_MARKERS)


def _child_environment(
    environ: Mapping[str, str], drop: Sequence[str], temp_dir: Optional[str]
) -> Tuple[Dict[str, str], Tuple[str, ...]]:
    """Return the agent's environment and the names that were removed from it."""
    extra = set(drop)
    dropped = sorted(name for name in environ if name in extra or _is_vouch_secret(name))
    child_env = {name: value for name, value in environ.items() if name not in dropped}
    if temp_dir is not None:
        for name in ("TMPDIR", "TMP", "TEMP"):
            child_env[name] = temp_dir
    return child_env, tuple(dropped)


def _resolve_executable(name: str, launch_cwd: str, search_path: Optional[str]) -> str:
    """Find the program to run, the way a shell would."""
    if not name:
        raise FenceCommandNotFoundError("no command given")
    if os.sep in name:
        candidate = path_as_found(os.path.join(launch_cwd, os.path.expanduser(name)))
        if not os.path.isfile(candidate):
            raise FenceCommandNotFoundError("command not found: %s" % name)
        return candidate
    found = shutil.which(name, path=search_path)
    if found is None:
        raise FenceCommandNotFoundError("command not found: %s" % name)
    return path_as_found(found)


#: A program name that is a Python interpreter: python, python3, python3.12,
#: python3.13t.
_PYTHON_NAME = re.compile(r"python(\d+(\.\d+)?t?)?(\.exe)?")


def _venv_config(env_dir: str) -> Dict[str, str]:
    """The ``key = value`` lines of a virtual environment's ``pyvenv.cfg``,
    or nothing when there is none."""
    found: Dict[str, str] = {}
    try:
        with open(os.path.join(env_dir, "pyvenv.cfg"), encoding="utf-8") as handle:
            for line in handle:
                key, sep, value = line.partition("=")
                if sep and value.strip():
                    found.setdefault(key.strip(), value.strip())
    except (OSError, UnicodeDecodeError):
        return {}
    return found


#: ``3.12`` from ``3.12.3``, ``3.13.0rc1`` or ``python3.12``.
_VERSION = re.compile(r"(?:python)?(3\.\d{1,2})[.\w]*")


def _install_folder(path: str) -> str:
    """``/opt/py/bin`` and ``/opt/py/bin/python`` both give ``/opt/py``."""
    folder = path if os.path.isdir(path) else os.path.dirname(path)
    return os.path.dirname(folder) if os.path.basename(folder) in ("bin", "sbin") else folder


def _is_install(prefix: str, version: Optional[str]) -> bool:
    """True when ``prefix`` really holds a Python: ``lib/pythonX.Y/os.py``,
    for the version ``X.Y`` when one is given, else for some version."""
    lib = os.path.join(prefix, "lib")
    if version is not None:
        return os.path.isfile(os.path.join(lib, "python" + version, "os.py"))
    try:
        names = os.listdir(lib)
    except OSError:
        return False
    return any(
        _VERSION.fullmatch(name) and os.path.isfile(os.path.join(lib, name, "os.py"))
        for name in names
    )


def _prefix_parts(prefix: str, with_config: bool = False) -> List[str]:
    """What a Python needs of the folder it is installed in (or of a virtual
    environment): its ``bin``, ``lib`` (``lib64`` too) and ``include``, and
    ``pyvenv.cfg`` for an environment. Never the whole folder, which may
    hold much else. Each must really lie in the folder, not lead out of it."""
    real = os.path.realpath(prefix)
    names = ["bin", "include"]
    try:
        names += sorted(n for n in os.listdir(real) if n.startswith("lib"))
    except OSError:
        return []
    parts: List[str] = []
    for name in names:
        part = os.path.realpath(os.path.join(real, name))
        if os.path.isdir(part) and _is_within(part, real) and part != real:
            parts.append(part)
    if with_config:
        config = os.path.realpath(os.path.join(real, "pyvenv.cfg"))
        if os.path.isfile(config) and os.path.dirname(config) == real:
            parts.append(config)
    return parts


def _python_paths(
    command: Sequence[str],
    launch_cwd: str = ".",
    environ: Optional[Mapping[str, str]] = None,
    writable: Sequence[str] = (),
) -> Tuple[str, ...]:
    """The folders a Python command needs to start inside the fence.

    When ``command`` starts a Python interpreter, these are the parts a
    Python needs (``bin``, ``lib`` and ``include``, and ``pyvenv.cfg`` for a
    virtual environment) of this Python (``sys.prefix`` and
    ``sys.base_prefix``, where Vouch Protocol itself is installed), of the
    virtual environment of the command's own interpreter, and of the Python
    install that environment was made from. They are for read and execute
    only, never for writing. For any other command, nothing.

    An install counts only when it really is one: it holds
    ``lib/pythonX.Y/os.py``, for the version the environment's
    ``pyvenv.cfg`` names, and the interpreter really lies in it. A ``home``
    in ``pyvenv.cfg`` that is not a full path counts for nothing.

    Nothing is given that holds or sits above a path that always stays
    outside the fence (the key store), your home folder or ``/``, nor
    anything in ``/etc``, nor a system folder the fence already opens.

    ``writable`` names the folders the agent may change (its workspace and
    its read-write paths). An interpreter there, its link and its
    ``pyvenv.cfg`` may have been changed by an agent in an earlier run, so
    nothing is read from them: only this Python's own folders are given.
    """
    environ = os.environ if environ is None else environ
    if not command:
        return ()
    try:
        executable = _resolve_executable(command[0], launch_cwd, environ.get("PATH"))
    except FenceCommandNotFoundError:
        return ()
    real = os.path.realpath(executable)
    if not (
        _PYTHON_NAME.fullmatch(os.path.basename(executable))
        or real == os.path.realpath(sys.executable)
    ):
        return ()
    protected = _protected_paths(FencePolicy(workspace=launch_cwd), environ)
    homes = {
        os.path.realpath(h)
        for h in (os.path.expanduser("~"), environ.get("HOME") or "")
        if h and os.path.isabs(h)
    }

    def unsafe(path: str) -> bool:
        return (
            path == os.sep
            or _is_within(path, "/etc")
            or any(_is_within(path, system) for system in _SYSTEM_READ_EXECUTE)
            or any(_is_within(h, path) for h in homes)
            or any(_overlaps(path, secret) for secret in protected)
        )

    this_python = ".".join(str(n) for n in sys.version_info[:2])
    # (folder, is a virtual environment)
    found: List[Tuple[str, bool]] = [(sys.prefix, sys.prefix != sys.base_prefix)]
    if _is_install(sys.base_prefix, this_python):
        found.append((sys.base_prefix, False))
    changeable = [os.path.realpath(os.path.expanduser(w)) for w in writable]
    env_dir = os.path.dirname(os.path.dirname(executable))
    if not any(
        _is_within(os.path.realpath(p), w) for p in (executable, env_dir) for w in changeable
    ):
        config = _venv_config(env_dir)
        if config:
            version = _VERSION.fullmatch(config.get("version_info") or config.get("version") or "")
            home = config.get("home", "")
            if version is not None and os.path.isabs(home):
                base = os.path.realpath(_install_folder(home))
                if (
                    not unsafe(base)
                    and _is_install(base, version.group(1))
                    and _is_within(real, base)
                ):
                    found += [(env_dir, True), (base, False)]
        else:
            named = _VERSION.fullmatch(os.path.basename(real))
            base = os.path.realpath(_install_folder(real))
            if not unsafe(base) and _is_install(base, named.group(1) if named else None):
                found.append((base, False))
    out: List[str] = []
    for prefix, is_env in found:
        prefix = os.path.realpath(prefix)
        if not os.path.isdir(prefix) or unsafe(prefix):
            continue
        for part in _prefix_parts(prefix, with_config=is_env):
            if not unsafe(part) and part not in out:
                out.append(part)
    return tuple(out)


def _require_executable_inside(executable: str, prepared: Sequence[_Prepared]) -> None:
    """Refuse early, with advice, when the program itself is outside the fence."""
    real = os.path.realpath(executable)
    for item in prepared:
        grant = item.grant
        if not grant.access & _FS_EXECUTE:
            continue
        if _is_within(real, grant.path) if grant.is_dir else real == grant.path:
            return
    folder = os.path.dirname(real)
    if os.path.basename(folder) in ("bin", "sbin"):
        folder = os.path.dirname(folder)
    raise FenceError(
        "%s is outside the fence, so it cannot run; allow its folder with "
        "read and execute access (--rx %s)" % (real, folder)
    )


def _sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def _checked_report_path(
    report_path: Optional[str], prepared: Sequence[_Prepared]
) -> Optional[str]:
    """Return where to write the report, refusing a place the agent can change."""
    if report_path is None:
        return None
    target = path_as_found(os.path.expanduser(report_path))
    real = os.path.join(os.path.realpath(os.path.dirname(target)), os.path.basename(target))
    for item in prepared:
        grant = item.grant
        if grant.kind not in _WRITABLE_KINDS:
            continue
        if _is_within(real, grant.path) if grant.is_dir else real == grant.path:
            raise FenceError(
                "the report %r sits where the fenced process can write; "
                "choose a path outside the fence" % report_path
            )
    return real


# How many symbolic links a path may pass through, as Linux allows.
_MAX_LINK_HOPS = 40


_ANONYMOUS_STREAM = re.compile(r"^(pipe|socket):\[[0-9]+\]$")


def _walk_grant_path(path: str) -> Tuple[List[Tuple[str, bool]], str]:
    """Resolve ``path`` one step at a time, the way the kernel does.

    Returns every place met on the way (each folder, each symbolic link
    name, each place a link leads to, through any number of hops) with a
    flag that is true when the path left that very visit again with
    ``..``, and the final real path. A final path of ``""`` means the grant
    is read from an unnamed pipe or socket (``/dev/stdin`` fed by a pipe),
    which has no file anyone could replace; the places walked to reach it
    still count.
    """
    visited: List[List[Any]] = [["/", False]]
    pending = [part for part in path.split("/") if part]
    pending.reverse()
    current = "/"
    # The visit the walk is standing in now (an index into visited).
    here = 0
    hops = 0
    stack: List[int] = []
    while pending:
        part = pending.pop()
        if part == ".":
            continue
        if part == "..":
            if current != "/":
                visited[here][1] = True
                current = os.path.dirname(current)
                here = stack.pop() if stack else 0
            continue
        candidate = os.path.join(current, part)
        visited.append([candidate, False])
        try:
            info = os.lstat(candidate)
        except OSError as exc:
            raise FenceError("cannot check the grant file %r: %s" % (path, exc))
        if stat.S_ISLNK(info.st_mode):
            hops += 1
            if hops > _MAX_LINK_HOPS:
                raise FenceError("the grant file %r is behind too many links" % path)
            link = os.readlink(candidate)
            if candidate.startswith("/proc/") and _ANONYMOUS_STREAM.match(link):
                return [(item[0], item[1]) for item in visited], ""
            if link.startswith("/"):
                current = "/"
                here = 0
                stack = []
            parts = [item for item in link.split("/") if item]
            parts.reverse()
            pending.extend(parts)
            continue
        stack.append(here)
        here = len(visited) - 1
        current = candidate
    return [(item[0], item[1]) for item in visited], current


_OCTAL_ESCAPE = re.compile(rb"\\([0-7]{3})")


def _mount_field(raw: bytes) -> str:
    """A path field of /proc/self/mountinfo, with every octal escape decoded."""
    decoded = _OCTAL_ESCAPE.sub(lambda m: bytes([int(m.group(1), 8)]), raw)
    return os.fsdecode(decoded)


def _fs_place(path: str) -> Optional[Tuple[int, str]]:
    """``path``'s device and its path inside that file system: the mount it
    sits on is found by the kernel's mount id (``mnt_id`` of an O_PATH
    handle), so stacked or hidden mounts cannot be mistaken for it. None
    when that cannot be read."""
    try:
        fd = os.open(path, getattr(os, "O_PATH", os.O_RDONLY) | os.O_CLOEXEC)
    except OSError:
        return None
    try:
        dev = os.fstat(fd).st_dev
        with open("/proc/self/fdinfo/%d" % fd, "rb") as handle:
            fdinfo = handle.read()
        with open("/proc/self/mountinfo", "rb") as handle:
            table = handle.read()
    except OSError:
        return None
    finally:
        os.close(fd)
    found = re.search(rb"^mnt_id:\s*([0-9]+)", fdinfo, re.M)
    if found is None:
        return None
    for line in table.splitlines():
        fields = line.split()
        if len(fields) < 5 or fields[0] != found.group(1):
            continue
        root = _mount_field(fields[3])
        point = _mount_field(fields[4])
        if not _is_within(path, point):
            return None
        rest = path[len(point) :].lstrip("/") if point != "/" else path.lstrip("/")
        return dev, os.path.normpath(os.path.join(root, rest)) if rest else root
    return None


def _kernel_writable_paths(kernel: Any) -> List[str]:
    """The file paths the grant chain lets the agent write: the write rules of
    the last (narrowest) rule set, which every level above it allows too."""
    rule_sets = getattr(kernel, "rule_sets", None) or []
    if not rule_sets:
        return []
    return [
        rule["path"]
        for rule in rule_sets[-1].get("rules", [])
        if rule.get("kind") == "file" and "write" in rule.get("ops", [])
    ]


def _check_grant_file(
    grant_file: str,
    prepared: Sequence[_Prepared],
    kernel_writable: Sequence[str] = (),
) -> None:
    """Refuse a grant file the agent could change or replace.

    The path is resolved one step at a time. Every folder and every
    symbolic link met on the way, through any number of hops, must sit
    outside the places the fenced process can write: a link the agent can
    rewrite would let it point the next run at a grant of its own. Each
    place is also compared by device and inode with the writable places,
    so the same folder seen through a bind mount counts, and a grant file
    with a second hard link is refused. ``kernel_writable`` lists the paths
    the grant itself lets the agent write (the kernel enforces them with or
    without Landlock); the grant file must sit outside those too.
    """
    given = os.path.expanduser(grant_file)
    if not given.startswith("/"):
        given = os.getcwd() + "/" + given
    visited, final = _walk_grant_path(given)
    refusal = FenceError(
        "the grant file %r sits where the fenced process can write, so it could "
        "swap the grant for the next run; keep it outside the fence (or pass "
        "--grant-any-issuer for a grant you signed for this run alone)" % grant_file
    )
    final_info: Optional[os.stat_result] = None
    if final:
        try:
            final_info = os.stat(final)
        except OSError as exc:
            raise FenceError("cannot check the grant file %r: %s" % (grant_file, exc))
    if final_info is not None and final_info.st_nlink > 1:
        raise FenceError(
            "the grant file %r has another hard link, which the fenced process might "
            "reach; keep a single copy outside the fence" % grant_file
        )

    def inside(place: str, was_left: bool, root: str, is_dir: bool = True) -> bool:
        if not is_dir:
            return place == root
        if was_left:
            # A folder the path only passed through and left with "..": the
            # agent can replace it only when it sits strictly inside a
            # writable folder (the writable folder itself is not its to move).
            return place != root and _is_within(place, root)
        return _is_within(place, root)

    roots: List[Tuple[str, bool, Optional[int]]] = [(root, True, None) for root in kernel_writable]
    for item in prepared:
        if item.grant.kind in _WRITABLE_KINDS:
            roots.append((item.grant.path, item.grant.is_dir, item.fd))
    writable: Set[Tuple[int, int]] = set()
    for root, is_dir, fd in roots:
        for place, was_left in visited:
            if inside(place, was_left, root, is_dir):
                raise refusal
        try:
            info = os.fstat(fd) if fd is not None else os.stat(root)
        except OSError:
            continue
        writable.add((info.st_dev, info.st_ino))
    if not writable:
        return
    # The same folder can appear at a second path through a bind mount. Every
    # folder walked through is an ancestor of the file or of a link target,
    # so comparing each one by identity finds a writable folder, or one of
    # its parents, under any name.
    for place, was_left in visited:
        if was_left:
            continue
        try:
            info = os.lstat(place)
        except OSError:
            continue
        if (info.st_dev, info.st_ino) in writable:
            raise refusal
    # A bind mount of a folder inside a writable one: compare paths inside
    # the file system, from the mount table.
    # Every folder on the way is compared too (the folder of each link name
    # and each folder walked through), so a link reached through a bind of
    # an inner folder counts. A folder the path left again with ".." counts
    # only when it sits strictly inside a writable folder.
    root_places = []
    for root, is_dir, _fd in roots:
        place = _fs_place(root)
        if place is not None:
            root_places.append((place, is_dir))
    if not root_places:
        return
    checks: List[Tuple[str, bool]] = [(final, False)] if final else []
    for place, was_left in visited:
        try:
            info = os.lstat(place)
        except OSError:
            continue
        folder = place if stat.S_ISDIR(info.st_mode) else os.path.dirname(place)
        checks.append((folder, was_left and folder == place))
    for path, was_left in checks:
        here = _fs_place(path)
        if here is None:
            continue
        for (dev, inner), is_dir in root_places:
            if here[0] != dev:
                continue
            if not is_dir:
                if here[1] == inner:
                    raise refusal
            elif _is_within(here[1], inner) and not (was_left and here[1] == inner):
                raise refusal


def _write_report(path: str, report: Mapping[str, Any]) -> None:
    scratch = "%s.%d.tmp" % (path, os.getpid())
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(scratch, flags, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2, sort_keys=True)
        handle.write("\n")
    os.replace(scratch, path)


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _make_plan(
    prepared: Sequence[_Prepared],
    policy: FencePolicy,
    argv: Sequence[str],
    environ: Mapping[str, str],
    abi_kernel: int,
    abi_used: int,
    launch_cwd: str,
    temp_dir: Optional[str],
) -> Tuple[FencePlan, Dict[str, str]]:
    executable = _resolve_executable(argv[0], launch_cwd, environ.get("PATH"))
    if abi_used:
        _require_executable_inside(executable, prepared)
    drop = tuple(policy.drop_env)
    if not policy.allow_local_services:
        drop += _LOCAL_SERVICE_ENV
    child_env, dropped = _child_environment(environ, drop, temp_dir)
    plan = FencePlan(
        fenced=abi_used > 0,
        landlock_abi_kernel=abi_kernel,
        landlock_abi_used=abi_used,
        workspace=prepared[0].grant.path,
        grants=tuple(item.grant for item in prepared),
        protected=_protected_paths(policy, environ),
        executable=executable,
        executable_sha256=_sha256_file(executable),
        argument_count=len(argv) - 1,
        dropped_env=dropped,
    )
    return plan, child_env


# --------------------------------------------------------------------------
# Launching
# --------------------------------------------------------------------------


def _close_other_fds(keep: Set[int]) -> None:
    """Close every descriptor except ``keep`` (runs in the child, before the fence)."""
    try:
        names = os.listdir("/proc/self/fd")
    except OSError:
        names = []
    if names:
        for name in names:
            fd = int(name)
            if fd in keep:
                continue
            try:
                os.close(fd)
            except OSError:
                # The handle used to list the directory is already gone.
                continue
        return
    try:
        limit = min(int(os.sysconf("SC_OPEN_MAX")), 65536)
    except (OSError, ValueError):
        limit = 4096
    start = 0
    for kept in sorted(keep):
        if kept > start:
            os.closerange(start, kept)
        start = kept + 1
    os.closerange(start, limit)


def _child(
    error_fd: int,
    close_fds: Sequence[int],
    ruleset_fd: Optional[int],
    syscall_filter: Optional[bytes],
    no_new_privs: bool,
    parent_pid: int,
    workspace: str,
    executable: str,
    argv: Sequence[str],
    env: Mapping[str, str],
    terminal: Optional[Tuple[int, Sequence[int], bool]],
) -> NoReturn:
    """Become the agent: fence this process, then replace it with the command.

    Runs in the supervisor's child. ``terminal`` is the pseudo-terminal the
    launcher owns, with the standard streams it stands in for.
    """
    try:
        for fd in close_fds:
            os.close(fd)
        # A session of its own: the agent cannot push keystrokes into the
        # terminal the launcher was started from. Given a pseudo-terminal, it
        # makes that its controlling terminal instead.
        os.setsid()
        if terminal is not None:
            slave, streams, null_stdin = terminal
            for fd in streams:
                os.dup2(slave, fd)
            if null_stdin:
                null = os.open(os.devnull, os.O_RDONLY)
                os.dup2(null, 0)
                os.close(null)
            if slave not in streams:
                os.close(slave)
            import fcntl
            import termios

            fcntl.ioctl(streams[0], termios.TIOCSCTTY, 0)
        if sys.platform.startswith("linux"):
            _end_with_parent(parent_pid)
        os.chdir(workspace)
        if no_new_privs:
            # Neither the agent nor anything it starts gains privileges
            # through a setuid program or file capabilities.
            _set_no_new_privs()
        if ruleset_fd is not None:
            _restrict_self(ruleset_fd)
            os.close(ruleset_fd)
        if syscall_filter is not None:
            _apply_filter(syscall_filter)
        os.execve(executable, list(argv), dict(env))
    except BaseException as exc:  # nothing may escape the child
        message = "%s: %s" % (type(exc).__name__, exc)
        os.write(error_fd, message.encode("utf-8", "replace")[:4096])
    finally:
        # Reached only when the command did not start. Leave at once, without
        # running the launcher's own cleanup a second time.
        os._exit(EXIT_CANNOT_START)


def _set_no_new_privs() -> None:
    """Set no_new_privs on this process; it is inherited and cannot be undone."""
    libc = _libc()
    ctypes.set_errno(0)
    result = libc.prctl(
        ctypes.c_int(_PR_SET_NO_NEW_PRIVS),
        ctypes.c_ulong(1),
        ctypes.c_ulong(0),
        ctypes.c_ulong(0),
        ctypes.c_ulong(0),
    )
    if result != 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))


def _end_with_parent(parent_pid: int) -> None:
    """Ask the kernel to end this process if the launcher goes away."""
    libc = _libc()
    ctypes.set_errno(0)
    result = libc.prctl(
        ctypes.c_int(_PR_SET_PDEATHSIG),
        ctypes.c_ulong(int(signal.SIGKILL)),
        ctypes.c_ulong(0),
        ctypes.c_ulong(0),
        ctypes.c_ulong(0),
    )
    if result != 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))
    if os.getppid() != parent_pid:
        raise ProcessLookupError("the launcher exited before the command started")


def _forwarded_signals() -> Set[Any]:
    """Signals the launcher passes on to the agent."""
    names = ("SIGINT", "SIGQUIT", "SIGTERM", "SIGHUP", "SIGWINCH")
    return {getattr(signal, name) for name in names if hasattr(signal, name)}


def _supervise_signals(pid: int, terminal: Optional["_Terminal"] = None) -> Callable[[], None]:
    """Pass stop requests on to the supervisor, which passes them on to the
    agent, while the launcher waits. With a launcher-owned terminal, a
    window-size change is copied to it first.

    The agent runs in its own session, so a terminal's interrupt reaches only
    the launcher, which hands it on.
    """

    def forward(signum: int, _frame: Any) -> None:
        if terminal is not None and signum == getattr(signal, "SIGWINCH", None):
            terminal.resize()
        try:
            os.kill(pid, signum)
        except ProcessLookupError:
            return

    previous: Dict[Any, Any] = {}
    for signum in _forwarded_signals():
        previous[signum] = signal.signal(signum, forward)

    def restore() -> None:
        for signum, handler in previous.items():
            signal.signal(signum, signal.SIG_DFL if handler is None else handler)

    return restore


def _spawn_and_wait(
    ruleset_fd: Optional[int],
    workspace: str,
    executable: str,
    argv: Sequence[str],
    env: Mapping[str, str],
    place: Optional[Callable[[int], None]] = None,
    syscall_filter: Any = None,
    on_exit: Optional[Callable[[], None]] = None,
    no_new_privs: bool = False,
    outcome: Optional[Dict[str, Any]] = None,
    no_core_dumps: bool = False,
) -> int:
    """Start the agent and return its exit code.

    With ``no_core_dumps`` the agent's tree starts with a core dump size
    limit of 1 byte, soft and hard: the value at which the kernel skips every
    core dump, to a file or to a program. A crash then never carries the
    agent's memory out of the tree.

    The launcher starts a supervisor for the run, and the supervisor starts
    the agent, in a PID namespace of its own where the machine allows one
    (see ``_supervisor``). Without one, the supervisor is a child subreaper: a process the agent
    leaves behind (detached, double-forked, in a session of its own) becomes
    the supervisor's child when its parent ends. Once the agent has ended,
    the supervisor stops and reaps those, and only those, and passes the
    agent's wait status back over a pipe. So nothing the agent started
    outlives the run, other runs and the launcher's own child processes are
    left alone, and the launcher reaps only the supervisor.
    ``outcome["leftovers"]`` says how many processes were stopped, and
    ``outcome["supervisorLost"]`` is set when the supervisor ended before
    reporting.

    With ``place``, the supervisor waits until ``place(pid)`` has put it
    under kernel enforcement, and starts the agent only then, so the agent
    is under it from its first instruction; the supervisor then leaves the
    sweep to the kernel enforcement. A ``place`` that raises stops the run
    before the command starts. ``syscall_filter`` is a seccomp program, or a
    function from the supervisor's process id to one, that the agent
    installs last. ``on_exit`` is called once the supervisor has ended and
    before it is reaped. With ``no_new_privs``, the agent sets no_new_privs
    before the command starts. When standard input is the user's terminal
    and the launcher runs in its foreground, the agent gets a
    pseudo-terminal the launcher owns instead (see ``_Terminal``).
    """
    if not hasattr(os, "fork"):
        if place is not None or syscall_filter is not None or no_new_privs:
            raise FenceStartError("kernel enforcement needs a system with fork")
        return subprocess.call(list(argv), executable=executable, cwd=workspace, env=dict(env))

    for stream in (sys.stdout, sys.stderr):
        try:
            stream.flush()
        except (OSError, ValueError):
            continue
    # Signal handlers can only be installed from the main thread. There, stop
    # requests are held back across the fork so none is lost before the
    # launcher is ready to pass it on.
    supervising = threading.current_thread() is threading.main_thread()
    signal_mask: Optional[Set[Any]] = None
    if supervising:
        signal_mask = signal.pthread_sigmask(signal.SIG_BLOCK, _forwarded_signals())
    parent_pid = os.getpid()
    error_read, error_write = os.pipe()
    status_read, status_write = os.pipe()
    gate_read: Optional[int] = None
    gate_write: Optional[int] = None
    if place is not None:
        gate_read, gate_write = os.pipe()
    terminal: Optional[_Terminal] = None
    wanted = _Terminal.wanted()
    if wanted:
        try:
            terminal = _Terminal(*wanted)
        except OSError:
            terminal = None
    quiet = _ignore_io_signals()
    restore: Callable[[], None] = lambda: None  # noqa: E731
    pid = 0
    try:
        try:
            pid = os.fork()
        except OSError as exc:
            for fd in (error_read, error_write, status_read, status_write, gate_read, gate_write):
                if fd is not None:
                    os.close(fd)
            if terminal is not None:
                terminal.close()
            quiet()
            raise FenceStartError("could not start a process: %s" % exc.strerror)
        if pid == 0:
            if gate_write is not None:
                os.close(gate_write)
            os.close(status_read)
            if no_core_dumps:
                import resource

                resource.setrlimit(resource.RLIMIT_CORE, (1, 1))
            _supervisor(
                error_read,
                error_write,
                status_write,
                gate_read,
                ruleset_fd,
                syscall_filter,
                no_new_privs,
                signal_mask,
                parent_pid,
                workspace,
                executable,
                argv,
                env,
                (terminal.slave, terminal.streams, terminal.null_stdin)
                if terminal is not None
                else None,
                place is None,
            )
        os.close(error_write)
        os.close(status_write)
        if terminal is not None:
            terminal.start()
        if supervising:
            restore = _supervise_signals(pid, terminal)
        if place is not None and gate_read is not None and gate_write is not None:
            os.close(gate_read)
            try:
                place(pid)
            except BaseException:
                # The supervisor sees the gate close without the go-ahead and
                # stops before the command starts.
                os.close(gate_write)
                _reap(pid, on_exit)
                os.close(error_read)
                os.close(status_read)
                restore()
                quiet()
                if terminal is not None:
                    terminal.close()
                raise
            os.write(gate_write, b"1")
            os.close(gate_write)
    finally:
        if signal_mask is not None:
            signal.pthread_sigmask(signal.SIG_SETMASK, signal_mask)
    lines: Dict[str, int] = {}
    try:
        with os.fdopen(error_read, "rb") as pipe:
            failure = pipe.read()
        with os.fdopen(status_read, "rb") as pipe:
            for line in pipe.read().decode("ascii", "replace").splitlines():
                key, _, value = line.partition(" ")
                try:
                    lines[key] = int(value)
                except ValueError:
                    continue
        supervisor_status = _reap(pid, on_exit)
    finally:
        restore()
        quiet()
        if terminal is not None:
            terminal.close()
    if outcome is not None and "isolation" in lines:
        outcome["isolation"] = "pid-namespace" if lines["isolation"] else "filter"
    if "status" not in lines or lines.get("lost"):
        # The supervisor ended before it reported: stop what is left of the
        # agent's session, as far as it can still be found. In a PID
        # namespace there is nothing to look for: its first process ends
        # with the supervisor, and the kernel ends everything left in it.
        if lines.get("agent") and not lines.get("isolation"):
            for left in _in_session(lines["agent"]):
                try:
                    os.kill(left, signal.SIGKILL)
                except ProcessLookupError:
                    pass
        if outcome is not None:
            outcome["supervisorLost"] = True
        if failure and not lines.get("agent"):
            raise FenceStartError(failure.decode("utf-8", "replace"))
        if "status" in lines:
            code = os.waitstatus_to_exitcode(lines["status"])
            return 128 - code if code < 0 else code
        code = os.waitstatus_to_exitcode(supervisor_status)
        return 128 - code if code < 0 else (code or 128 + int(signal.SIGKILL))
    if outcome is not None:
        outcome["leftovers"] = lines.get("leftovers", 0)
    if failure:
        raise FenceStartError(failure.decode("utf-8", "replace"))
    code = os.waitstatus_to_exitcode(lines["status"])
    return 128 - code if code < 0 else code


class _LauncherGone(Exception):
    """The launcher ended while the supervisor waited for the agent."""


def _ignore_io_signals() -> Callable[[], None]:
    """Ignore the signals file descriptors can be set to send (SIGIO, also
    called SIGPOLL, and SIGURG) until the returned function is called. Only
    the main thread can do this; elsewhere it does nothing."""
    if threading.current_thread() is not threading.main_thread():
        return lambda: None
    previous: Dict[Any, Any] = {}
    for name in ("SIGIO", "SIGURG"):
        signum = getattr(signal, name, None)
        if signum is not None:
            previous[signum] = signal.signal(signum, signal.SIG_IGN)

    def restore() -> None:
        for signum, handler in previous.items():
            signal.signal(signum, signal.SIG_DFL if handler is None else handler)

    return restore


def _proc_stat_fields(proc: int, name: str) -> Optional[List[bytes]]:
    """The fields of /proc/<name>/stat after the command name, read through
    the open /proc folder ``proc``; None when the process is gone."""
    try:
        fd = os.open("%s/stat" % name, os.O_RDONLY | os.O_CLOEXEC, dir_fd=proc)
        try:
            data = os.read(fd, 4096)
        finally:
            os.close(fd)
    except (FileNotFoundError, ProcessLookupError):
        # Gone before it was opened, or between being opened and being read.
        return None
    # The command name is in parentheses and may hold anything, so the
    # fields are counted from the last closing parenthesis.
    return data[data.rfind(b")") + 2 :].split()


def _children(pid: int, proc: Optional[int] = None, running: bool = False) -> Set[int]:
    """The processes whose parent is ``pid``, read from /proc (through the
    open folder ``proc`` when given); with ``running``, only those that have
    not already ended (zombies). A /proc that cannot be read raises."""
    opened = proc is None
    if proc is None:
        proc = os.open("/proc", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        found: Set[int] = set()
        for name in os.listdir(proc):
            if not name.isdigit():
                continue
            fields = _proc_stat_fields(proc, name)
            if fields is not None and len(fields) > 1 and fields[1] == str(pid).encode():
                if not (running and fields[0] == b"Z"):
                    found.add(int(name))
        return found
    finally:
        if opened:
            os.close(proc)


def _in_session(sid: int) -> Set[int]:
    """The processes in session ``sid``, read from /proc; empty when /proc
    cannot be read."""
    found: Set[int] = set()
    try:
        proc = os.open("/proc", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    except OSError:
        return found
    try:
        for name in os.listdir(proc):
            if not name.isdigit():
                continue
            try:
                fields = _proc_stat_fields(proc, name)
            except OSError:
                continue
            if fields is not None and len(fields) > 3 and fields[3] == str(sid).encode():
                found.add(int(name))
    except OSError:
        pass
    finally:
        os.close(proc)
    return found


def _sweep(proc: int) -> int:
    """Stop and reap every child of this process, and theirs as they become
    its children, and return how many it stopped. Called by the supervisor,
    a child subreaper whose only children are the agent's tree, with /proc
    opened before the agent started. Anything it cannot read raises, so a
    sweep that could not look is never reported as clean."""
    me = os.getpid()
    stopped: Set[int] = set()
    for _ in range(100000):
        left = _children(me, proc)
        if not left:
            break
        running = _children(me, proc, running=True)
        for pid in left:
            try:
                os.kill(pid, signal.SIGKILL)
                if pid in running:
                    stopped.add(pid)
            except ProcessLookupError:
                pass
        for pid in left:
            try:
                os.waitpid(pid, 0)
            except ChildProcessError:
                pass
    else:
        raise OSError(errno.EAGAIN, "the agent's processes kept multiplying")
    while True:
        try:
            pid, _ = os.waitpid(-1, os.WNOHANG)
        except ChildProcessError:
            break
        if pid == 0:
            break
    return len(stopped)


# Run the agent in a PID namespace of its own where the kernel lets an
# ordinary user make one (with a user namespace that maps the user to
# itself). Tests turn it off to check the other path.
_USE_PID_NAMESPACE = True
_CLONE_NEWUSER = 0x10000000
_CLONE_NEWPID = 0x20000000


def _enter_namespaces() -> None:
    """Make a user namespace mapping this user to itself, and a PID
    namespace whose first process is this process's next child."""
    uid, gid = os.getuid(), os.getgid()
    libc = _libc()
    ctypes.set_errno(0)
    if libc.unshare(ctypes.c_int(_CLONE_NEWUSER | _CLONE_NEWPID)) != 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code))
    for name, text in (
        ("uid_map", "%d %d 1\n" % (uid, uid)),
        ("setgroups", "deny"),
        ("gid_map", "%d %d 1\n" % (gid, gid)),
    ):
        with open("/proc/self/" + name, "w") as handle:
            handle.write(text)


def _pid_namespace_works() -> bool:
    """Whether this machine lets an ordinary user run a process in a PID
    namespace of its own: tried in a throwaway child, because a half-made
    namespace cannot be undone. Blocked by kernel.unprivileged_userns_clone
    = 0, user.max_user_namespaces = 0, or Ubuntu's AppArmor restriction on
    unprivileged user namespaces."""
    if not _USE_PID_NAMESPACE or not sys.platform.startswith("linux"):
        return False
    try:
        pid = os.fork()
    except OSError:
        return False
    if pid == 0:
        code = 1
        try:
            _enter_namespaces()
            child = os.fork()
            if child == 0:
                os._exit(0 if os.getpid() == 1 else 1)
            _, status = os.waitpid(child, 0)
            code = 0 if os.waitstatus_to_exitcode(status) == 0 else 1
        except BaseException:
            code = 1
        os._exit(code)
    _, status = os.waitpid(pid, 0)
    return os.waitstatus_to_exitcode(status) == 0


def _namespace_init(status_write: int, start_agent: Callable[[], NoReturn]) -> NoReturn:
    """The first process of the agent's PID namespace. It starts the agent,
    passes stop requests on to it, reaps what is orphaned, and when the
    agent ends stops everything else in the namespace, counts what it
    stopped, and writes the agent's wait status. When this process ends,
    the kernel ends whatever is left in the namespace."""
    code = 1
    try:
        _libc().prctl(
            ctypes.c_int(_PR_SET_PDEATHSIG),
            ctypes.c_ulong(int(signal.SIGKILL)),
            ctypes.c_ulong(0),
            ctypes.c_ulong(0),
            ctypes.c_ulong(0),
        )
        agent = [0]

        def forward(signum: int, _frame: Any) -> None:
            if agent[0]:
                try:
                    os.kill(agent[0], signum)
                except ProcessLookupError:
                    pass

        for signum in _forwarded_signals():
            signal.signal(signum, forward)
        pid = os.fork()
        if pid == 0:
            for signum in _forwarded_signals():
                signal.signal(signum, signal.SIG_DFL)
            start_agent()
        agent[0] = pid
        status = 0
        while True:
            done, wait_status = os.waitpid(-1, 0)
            if done == pid:
                status = wait_status
                break
        agent[0] = 0
        # Reap what has already ended: only what is still running counts.
        while True:
            try:
                done, _ = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                break
            if done == 0:
                break
        # Everything else in the namespace: the agent's leftovers.
        try:
            os.kill(-1, signal.SIGKILL)
        except ProcessLookupError:
            pass
        stopped = 0
        while True:
            try:
                os.waitpid(-1, 0)
            except ChildProcessError:
                break
            stopped += 1
        os.write(status_write, b"status %d\nleftovers %d\n" % (status, stopped))
        code = 0
    finally:
        os._exit(code)


def _supervisor(
    error_read: int,
    error_write: int,
    status_write: int,
    gate_read: Optional[int],
    ruleset_fd: Optional[int],
    syscall_filter: Any,
    no_new_privs: bool,
    signal_mask: Optional[Set[Any]],
    launcher_pid: int,
    workspace: str,
    executable: str,
    argv: Sequence[str],
    env: Mapping[str, str],
    terminal: Optional[Tuple[int, Sequence[int], bool]],
    sweep: bool,
) -> NoReturn:
    """The launcher's child for one run.

    Where the machine allows it, the agent runs in a PID namespace of its
    own (``_namespace_init`` is its first process): from there the agent
    cannot name the supervisor, the launcher or any other process outside,
    and when the namespace's first process ends the kernel ends everything
    left in it. Elsewhere the supervisor makes itself a child subreaper,
    starts the agent as its own child, and when the agent ends stops and
    reaps everything it left behind (only its own descendants), through a
    /proc folder it opened before the agent started; a sweep that cannot
    read /proc fails. Either way it writes the agent's wait status, how
    many processes were stopped, and which isolation was used to
    ``status_write``."""
    code = EXIT_CANNOT_START
    try:
        os.close(error_read)
        # A process group of its own, apart from the launcher's.
        os.setpgid(0, 0)
        keep = {0, 1, 2, error_write, status_write}
        for fd in (gate_read, ruleset_fd):
            if fd is not None:
                keep.add(fd)
        if terminal is not None:
            keep.add(terminal[0])
        _close_other_fds(keep)
        libc = _libc()
        if sys.platform.startswith("linux"):
            # If the launcher ends, stop the agent and sweep.
            libc.prctl(
                ctypes.c_int(_PR_SET_PDEATHSIG),
                ctypes.c_ulong(int(signal.SIGUSR2)),
                ctypes.c_ulong(0),
                ctypes.c_ulong(0),
                ctypes.c_ulong(0),
            )
            if os.getppid() != launcher_pid:
                raise ProcessLookupError("the launcher exited before the command started")
        # Before any placement under kernel enforcement, whose rules refuse
        # making namespaces.
        namespace = _pid_namespace_works()
        if namespace:
            _enter_namespaces()
        if gate_read is not None:
            # Wait until the launcher has placed this process under kernel
            # enforcement. Anything but the go-ahead means stop here.
            if os.read(gate_read, 1) != b"1":
                raise FenceStartError("kernel enforcement could not be set up")
            os.close(gate_read)
        proc: Optional[int] = None
        if sweep and not namespace:
            proc = os.open("/proc", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
        if sys.platform.startswith("linux") and not namespace:
            ctypes.set_errno(0)
            if (
                libc.prctl(
                    ctypes.c_int(_PR_SET_CHILD_SUBREAPER),
                    ctypes.c_ulong(1),
                    ctypes.c_ulong(0),
                    ctypes.c_ulong(0),
                    ctypes.c_ulong(0),
                )
                != 0
            ):
                raise FenceStartError(
                    "could not watch the agent's processes: %s" % os.strerror(ctypes.get_errno())
                )
        if callable(syscall_filter):
            # In a PID namespace the agent cannot name the launcher or the
            # supervisor, so the filter leaves out the rules that name them.
            syscall_filter = syscall_filter(None if namespace else os.getpid())
        agent = [0]

        def forward(signum: int, _frame: Any) -> None:
            if agent[0]:
                try:
                    os.kill(agent[0], signum)
                except ProcessLookupError:
                    pass

        def gone(_signum: int, _frame: Any) -> None:
            raise _LauncherGone()

        for signum in _forwarded_signals():
            signal.signal(signum, forward)
        signal.signal(signal.SIGUSR2, gone)
        for name in ("SIGIO", "SIGURG"):
            if hasattr(signal, name):
                signal.signal(getattr(signal, name), signal.SIG_IGN)
        pid = os.fork()
        if pid == 0:
            for signum in list(_forwarded_signals()) + [signal.SIGUSR2]:
                signal.signal(signum, signal.SIG_DFL)
            for name in ("SIGIO", "SIGURG"):
                if hasattr(signal, name):
                    signal.signal(getattr(signal, name), signal.SIG_DFL)
            if signal_mask is not None:
                signal.pthread_sigmask(signal.SIG_SETMASK, signal_mask)
            close = [status_write]
            if proc is not None:
                close.append(proc)

            def start_agent() -> NoReturn:
                _child(
                    error_write,
                    close,
                    ruleset_fd,
                    syscall_filter,
                    no_new_privs,
                    os.getppid(),
                    workspace,
                    executable,
                    argv,
                    env,
                    terminal,
                )

            if namespace:
                _namespace_init(status_write, start_agent)
            start_agent()
        agent[0] = pid
        os.close(error_write)
        if terminal is not None:
            os.close(terminal[0])
        if ruleset_fd is not None:
            os.close(ruleset_fd)
        os.write(
            status_write,
            b"agent %d\nisolation %d\n" % (pid, 1 if namespace else 0),
        )
        if signal_mask is not None:
            signal.pthread_sigmask(signal.SIG_SETMASK, signal_mask)
        try:
            _, status = os.waitpid(pid, 0)
        except _LauncherGone:
            try:
                os.kill(pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            _, status = os.waitpid(pid, 0)
        agent[0] = 0
        if namespace:
            # The namespace's first process wrote the agent's status; if it
            # ended any other way, the run is reported as lost.
            if os.waitstatus_to_exitcode(status) != 0:
                os.write(status_write, b"lost 1\n")
        else:
            try:
                leftovers = _sweep(proc) if proc is not None else 0
            except OSError:
                os.write(status_write, b"status %d\nlost 1\n" % status)
            else:
                os.write(status_write, b"status %d\nleftovers %d\n" % (status, leftovers))
        code = 0
    except BaseException as exc:  # nothing may escape the supervisor
        try:
            message = "%s: %s" % (type(exc).__name__, exc)
            os.write(error_write, message.encode("utf-8", "replace")[:4096])
        except OSError:
            pass
        if sweep:
            try:
                _sweep(os.open("/proc", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC))
            except BaseException:
                pass
    finally:
        os._exit(code)


# The escape filter's states (see _EscapeFilter).
_GROUND, _ESC, _ESC_INTER, _CSI, _OSC, _OSC_ESC, _STR, _STR_ESC = range(8)


class _EscapeFilter:
    """Keeps, of what the agent writes to the user's terminal, only what
    draws on the screen, and removes everything else. It reads the output
    the way a terminal does (the DEC VT500 parser) and works on a stream, so
    a sequence split across writes is read as one.

    What passes:

    * text (valid UTF-8; a byte that is not becomes U+FFFD, the
      replacement character a UTF-8 terminal shows for it anyway), with
      the control characters backspace, tab, line feed, carriage return
      and bell;
    * CSI sequences that set colours and styles (SGR, ``m``), move the
      cursor (``A`` to ``H``, ``f``, ``d``, ``s``, ``u``), erase, insert or
      delete (``J``, ``K``, ``L``, ``M``, ``P``, ``@``, ``X``), scroll
      (``S``, ``T``) or set the scroll region (``r``), with numbers and
      semicolons only;
    * the private modes that show or hide the cursor (``?25``), switch to
      the alternate screen (``?1049``) and turn on bracketed paste
      (``?2004``);
    * ``ESC 7`` and ``ESC 8`` (save and restore the cursor) and ``ESC M``
      (scroll back one line), which ``less`` and other full-screen tools
      use;
    * OSC 8 hyperlinks to an ``http`` or ``https`` address made of the
      characters an address may hold, or with no address (which ends a
      link). ``file`` links are removed: some terminals hand the path to
      the host's file opener.

    Everything else is removed: every other OSC (the clipboard, titles,
    colour queries and changes), DCS, APC, PM and SOS strings, every other
    CSI and escape sequence (the device and window queries a terminal
    answers by typing into its input among them), the other control
    characters, and C1 controls (U+0080 to U+009F) in any form. ESC, CAN
    and SUB end any sequence or string; ESC starts a new one. A sequence
    longer than the limits below is removed whole.

    At the end of the run (``flush``) it puts back what the agent left
    switched: the alternate screen, bracketed paste, a hidden cursor, a
    scroll region, colours and an open hyperlink."""

    _CSI_LIMIT = 64
    _OSC_LIMIT = 2304
    _URI_LIMIT = 2048

    # Valid UTF-8 apart from C1 controls, and the kept control characters.
    _TEXT = re.compile(
        rb"(?:[\x07-\x0a\x0d\x20-\x7e]|\xc2[\xa0-\xbf]|[\xc3-\xdf][\x80-\xbf]"
        rb"|\xe0[\xa0-\xbf][\x80-\xbf]|[\xe1-\xec\xee\xef][\x80-\xbf]{2}"
        rb"|\xed[\x80-\x9f][\x80-\xbf]|\xf0[\x90-\xbf][\x80-\xbf]{2}"
        rb"|[\xf1-\xf3][\x80-\xbf]{3}|\xf4[\x80-\x8f][\x80-\xbf]{2})+"
    )
    _KEPT_CSI = re.compile(
        rb"\x1b\[([0-9;]{0,64})([@A-HJ-MPSTXdfmrsu])|\x1b\[(\?(?:25|1049|2004))([hl])"
    )
    _NUMBERS = re.compile(rb"[0-9;]*")
    _FINALS = frozenset(b"@ABCDEFGHJKLMPSTXdfmrsu")
    _PRIVATE = (b"?25", b"?1049", b"?2004")
    _CSI_BYTES = re.compile(rb"[\x20-\x3f]+")
    _OSC_BYTES = re.compile(rb"[\x20-\x7e]+")
    # Inside a string that is dropped, only these bytes can end it.
    _SKIP = re.compile(rb"[^\x07\x18\x1a\x1b\xc2]+")
    _HYPERLINK = re.compile(
        rb"8;([A-Za-z0-9_.:=+-]{0,250});"
        rb"((?:(?i:https?)://(?:[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=-]|%[0-9A-Fa-f]{2})*)?)"
    )
    _C1 = {0x90: _STR, 0x98: _STR, 0x9B: _CSI, 0x9D: _OSC, 0x9E: _STR, 0x9F: _STR}

    def __init__(self) -> None:
        self.state = _GROUND
        self.partial = b""  # an unfinished UTF-8 character
        self.seq = bytearray()  # the CSI parameters or OSC text being read
        self.bad = False  # the sequence being read is removed
        self.modes: Dict[bytes, bool] = {}
        self.styled = False
        self.region = False
        self.linked = False

    def feed(self, data: bytes) -> bytes:
        if self.partial:
            data = self.partial + data
            self.partial = b""
        out = bytearray()
        i = 0
        n = len(data)
        while i < n:
            state = self.state
            if state == _GROUND:
                m = self._TEXT.match(data, i)
                if m is not None:
                    out += m.group()
                    i = m.end()
                    continue
                m = self._KEPT_CSI.match(data, i)
                if m is not None:
                    if m.group(1) is not None:
                        out += self._csi(m.group(1), m.group(2)[0])
                    else:
                        out += self._csi(m.group(3), m.group(4)[0])
                    i = m.end()
                    continue
            elif state == _STR or (state == _OSC and self.bad):
                m = self._SKIP.match(data, i)
                if m is not None:
                    i = m.end()
                    continue
            elif state == _OSC or state == _CSI:
                m = (self._OSC_BYTES if state == _OSC else self._CSI_BYTES).match(data, i)
                if m is not None:
                    self._collect(m.group(), self._OSC_LIMIT if state == _OSC else self._CSI_LIMIT)
                    i = m.end()
                    continue
            char, size = self._decode(data, i)
            if not size:
                self.partial = data[i:]
                break
            self._step(char, data[i : i + size], out)
            i += size
        return bytes(out)

    def flush(self) -> bytes:
        """Ends the stream: removes what is unfinished and puts back what
        the agent left switched."""
        self.partial = b""
        self._reset()
        out = bytearray()
        if self.linked:
            out += b"\x1b]8;;\x1b\\"
        if self.modes.get(b"?1049"):
            out += b"\x1b[?1049l"
        if self.modes.get(b"?2004"):
            out += b"\x1b[?2004l"
        if self.modes.get(b"?25") is False:
            out += b"\x1b[?25h"
        if self.region:
            out += b"\x1b7\x1b[r\x1b8"
        if self.styled:
            out += b"\x1b[m"
        self.modes.clear()
        self.styled = self.region = self.linked = False
        return bytes(out)

    def _reset(self) -> None:
        self.state = _GROUND
        self.seq.clear()
        self.bad = False

    def _collect(self, data: bytes, limit: int) -> None:
        if self.bad:
            return
        if len(self.seq) + len(data) > limit:
            self.bad = True
            self.seq.clear()
        else:
            self.seq += data

    @staticmethod
    def _decode(data: bytes, i: int) -> Tuple[int, int]:
        """(code point, length) of the UTF-8 character at ``i``; U+FFFD
        for bytes that are not valid UTF-8; length 0 when the character is
        unfinished at the end of ``data``."""
        b = data[i]
        if b < 0x80:
            return b, 1
        if 0xC2 <= b <= 0xDF:
            need, low, high, code = 1, 0x80, 0xBF, b & 0x1F
        elif b == 0xE0:
            need, low, high, code = 2, 0xA0, 0xBF, 0
        elif b == 0xED:
            need, low, high, code = 2, 0x80, 0x9F, 0xD
        elif 0xE1 <= b <= 0xEF:
            need, low, high, code = 2, 0x80, 0xBF, b & 0x0F
        elif b == 0xF0:
            need, low, high, code = 3, 0x90, 0xBF, 0
        elif 0xF1 <= b <= 0xF3:
            need, low, high, code = 3, 0x80, 0xBF, b & 0x07
        elif b == 0xF4:
            need, low, high, code = 3, 0x80, 0x8F, 4
        else:
            return 0xFFFD, 1
        for k in range(1, need + 1):
            if i + k >= len(data):
                return 0, 0
            c = data[i + k]
            if not low <= c <= high:
                return 0xFFFD, k
            code = (code << 6) | (c & 0x3F)
            low, high = 0x80, 0xBF
        return code, need + 1

    def _step(self, c: int, raw: bytes, out: bytearray) -> None:
        state = self.state
        # In any state: CAN and SUB cancel, a C1 control ends what is being
        # read and starts its own sequence (removed whole), ESC starts a new
        # sequence or, in a string, may be the start of its terminator.
        if c == 0x18 or c == 0x1A:
            self._reset()
            return
        if 0x80 <= c <= 0x9F:
            self._reset()
            self.state = self._C1.get(c, _GROUND)
            self.bad = True
            return
        if c == 0x1B:
            if state == _OSC:
                self.state = _OSC_ESC
            elif state == _STR:
                self.state = _STR_ESC
            else:
                self._reset()
                self.state = _ESC
            return
        if state == _OSC_ESC or state == _STR_ESC:
            if c == 0x5C:  # ESC \ ends the string
                if state == _OSC_ESC:
                    self._end_osc(b"\x1b\\", out)
                else:
                    self._reset()
                return
            # Any other ESC ends the string unfinished and starts a new
            # sequence.
            self._reset()
            state = self.state = _ESC
        if state == _GROUND:
            if c >= 0x20 and c != 0x7F:
                out += raw if c != 0xFFFD else b"\xef\xbf\xbd"
            elif c in (0x07, 0x08, 0x09, 0x0A, 0x0D):
                out += raw
            return
        if state == _ESC:
            if c == 0x5B:
                self.state = _CSI
            elif c == 0x5D:
                self.state = _OSC
            elif c in (0x50, 0x58, 0x5E, 0x5F):  # DCS, SOS, PM, APC
                self.state = _STR
            elif 0x20 <= c <= 0x2F:
                self.state = _ESC_INTER
            elif c in (0x37, 0x38, 0x4D):  # ESC 7, ESC 8, ESC M
                out += b"\x1b" + raw
                self.state = _GROUND
            elif 0x30 <= c <= 0x7E:
                self.state = _GROUND
            else:
                self._control(c, raw, out)
            return
        if state == _ESC_INTER:
            if 0x30 <= c <= 0x7E:
                self.state = _GROUND
            else:
                self._control(c, raw, out)
            return
        if state == _CSI:
            if 0x40 <= c <= 0x7E:
                params, bad = bytes(self.seq), self.bad
                self._reset()
                if not bad:
                    out += self._csi(params, c)
            elif 0x20 <= c <= 0x3F:
                self._collect(raw, self._CSI_LIMIT)
            elif c < 0x20 or c == 0x7F:
                self._control(c, raw, out)
            else:
                self.bad = True
            return
        if state == _OSC:
            if c == 0x07:
                self._end_osc(b"\x07", out)
            elif 0x20 <= c <= 0x7E:
                self._collect(raw, self._OSC_LIMIT)
            else:
                # Control characters and anything outside ASCII.
                self.bad = True
                self.seq.clear()
            return
        # _STR: the string's contents are removed.

    @staticmethod
    def _control(c: int, raw: bytes, out: bytearray) -> None:
        """A control character inside an escape or CSI sequence: a terminal
        carries it out at once, so the kept ones pass; others are removed."""
        if c in (0x07, 0x08, 0x09, 0x0A, 0x0D):
            out += raw

    def _csi(self, params: bytes, final: int) -> bytes:
        """The CSI sequence to write for ``params`` and ``final``, or b""
        when it is removed."""
        if params in self._PRIVATE:
            if final in (0x68, 0x6C):  # h, l
                self.modes[params] = final == 0x68
                return b"\x1b[" + params + bytes((final,))
            return b""
        if final not in self._FINALS or self._NUMBERS.fullmatch(params) is None:
            return b""
        if final in (0x53, 0x54) and b";" in params:  # S, T: one number only
            return b""
        if final == 0x6D:
            self.styled = params not in (b"", b"0")
        elif final == 0x72:
            self.region = params != b""
        return b"\x1b[" + params + bytes((final,))

    def _end_osc(self, terminator: bytes, out: bytearray) -> None:
        body, bad = bytes(self.seq), self.bad
        self._reset()
        if bad:
            return
        m = self._HYPERLINK.fullmatch(body)
        if m is None or len(m.group(2)) > self._URI_LIMIT:
            return
        self.linked = bool(m.group(2))
        out += b"\x1b]" + body + terminator


class _Terminal:
    """A pseudo-terminal the launcher owns, standing in for the user's
    terminal on the agent's standard streams, so the agent never holds the
    user's terminal. Started in the terminal's foreground with standard
    input on it, the launcher relays both ways and keeps the window size in
    step. Otherwise (in the background, or with standard input elsewhere)
    it relays the agent's output only, and a terminal on standard input is
    replaced with /dev/null. Either way it closes the pseudo-terminal when
    the agent ends, so nothing the agent left behind can read what the user
    types next. Of the agent's output it passes on only what
    ``_EscapeFilter`` keeps: what draws on the screen."""

    def __init__(self, streams: Sequence[int], interactive: bool, null_stdin: bool) -> None:
        import termios

        self.streams = list(streams)
        self.interactive = interactive
        self.null_stdin = null_stdin
        self.tty = 0 if interactive else self.streams[0]
        self.out = next((fd for fd in (1, 2) if fd in streams), self.tty)
        self.master, self.slave = os.openpty()
        self.saved = termios.tcgetattr(self.tty)
        settings = termios.tcgetattr(self.tty)
        # Ctrl-Z would stop the agent with nothing to resume it; pass it on
        # as a keystroke instead.
        settings[6][termios.VSUSP] = b"\x00"
        termios.tcsetattr(self.slave, termios.TCSANOW, settings)
        self.resize()
        self.wake_read, self.wake_write = os.pipe()
        self.thread: Optional[threading.Thread] = None
        self.raw = False
        self.escapes = _EscapeFilter()

    @staticmethod
    def wanted() -> Optional[Tuple[List[int], bool, bool]]:
        """(streams, interactive, null_stdin) when any standard stream is a
        terminal: the streams the pseudo-terminal stands in for, whether
        the launcher relays input too (it runs in the terminal's foreground
        with standard input on it), and whether a terminal on standard input
        is replaced with /dev/null; else None."""
        if not sys.platform.startswith("linux"):
            return None
        ttys = []
        for fd in (0, 1, 2):
            try:
                if os.isatty(fd):
                    ttys.append(fd)
            except OSError:
                continue
        if not ttys:
            return None
        interactive = False
        if 0 in ttys:
            try:
                interactive = os.tcgetpgrp(0) == os.getpgrp()
            except OSError:
                interactive = False
        if interactive:
            return ttys, True, False
        streams = [fd for fd in ttys if fd != 0]
        if not streams:
            return [0], False, True
        return streams, False, 0 in ttys

    def resize(self) -> None:
        import fcntl
        import termios

        try:
            size = fcntl.ioctl(self.tty, termios.TIOCGWINSZ, b"\0" * 8)
            fcntl.ioctl(self.master, termios.TIOCSWINSZ, size)
        except OSError:
            pass

    def start(self) -> None:
        import termios
        import tty

        os.close(self.slave)
        self.slave = -1
        if self.interactive:
            tty.setraw(self.tty, termios.TCSADRAIN)
            self.raw = True
        self.thread = threading.Thread(target=self._relay, name="vouch-run-terminal")
        self.thread.daemon = True
        self.thread.start()

    def _relay(self) -> None:
        import select

        sources = [self.master, self.wake_read]
        if self.interactive:
            sources.insert(0, self.tty)
        while self.master in sources:
            try:
                ready, _, _ = select.select(sources, [], [])
            except (OSError, ValueError):
                return
            if self.wake_read in ready:
                # The agent has ended: pass on what it wrote last, then stop.
                self._drain()
                return
            for fd in ready:
                try:
                    data = os.read(fd, 65536)
                except OSError:
                    data = b""
                if not data:
                    sources.remove(fd)
                    continue
                try:
                    if fd == self.tty:
                        _write_all(self.master, data)
                    else:
                        _write_all(self.out, self.escapes.feed(data))
                except OSError:
                    return
        try:
            _write_all(self.out, self.escapes.flush())
        except OSError:
            pass

    def _drain(self) -> None:
        import select

        while True:
            try:
                ready, _, _ = select.select([self.master], [], [], 0.2)
                if not ready:
                    break
                data = os.read(self.master, 65536)
            except OSError:
                break
            if not data:
                break
            try:
                _write_all(self.out, self.escapes.feed(data))
            except OSError:
                return
        try:
            _write_all(self.out, self.escapes.flush())
        except OSError:
            pass

    def close(self) -> None:
        import termios

        try:
            os.write(self.wake_write, b"x")
        except OSError:
            pass
        if self.thread is not None:
            self.thread.join(2)
        if self.raw:
            try:
                termios.tcsetattr(self.tty, termios.TCSADRAIN, self.saved)
            except termios.error:
                pass
        for fd in (self.master, self.slave, self.wake_read, self.wake_write):
            if fd >= 0:
                try:
                    os.close(fd)
                except OSError:
                    pass


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        view = view[written:]


def _reap(pid: int, on_exit: Optional[Callable[[], None]]) -> int:
    """Wait for the child to end, call ``on_exit`` while it is not yet
    reaped, then reap it and return its wait status."""
    if on_exit is not None:
        os.waitid(os.P_PID, pid, os.WEXITED | os.WNOWAIT)
        on_exit()
    _, status = os.waitpid(pid, 0)
    return status


def plan_fence(
    command: Sequence[str],
    policy: Optional[FencePolicy] = None,
    *,
    env: Optional[Mapping[str, str]] = None,
) -> FencePlan:
    """Resolve the fence a run would apply, without running anything.

    Args:
        command: The program and its arguments.
        policy: What the agent may reach. Defaults to the current folder.
        env: Environment to plan against. Defaults to this process's.

    Returns:
        The resolved plan. ``plan.fenced`` is False when this machine cannot
        enforce the fence.

    Raises:
        FenceError: The policy was refused or a path cannot be used.
        FenceCommandNotFoundError: The command does not exist.
    """
    policy = policy if policy is not None else FencePolicy()
    argv = [str(part) for part in command]
    if not argv:
        raise FenceCommandNotFoundError("no command given")
    environ = dict(os.environ if env is None else env)
    abi_kernel = landlock_abi()
    abi_used = min(abi_kernel, MAX_LANDLOCK_ABI)
    prepared = _prepare(policy, abi_used, None, environ)
    try:
        plan, _ = _make_plan(
            prepared, policy, argv, environ, abi_kernel, abi_used, os.getcwd(), None
        )
    finally:
        _close_prepared(prepared)
    return plan


def run_fenced(
    command: Sequence[str],
    policy: Optional[FencePolicy] = None,
    *,
    allow_unfenced: bool = False,
    report_path: Optional[str] = None,
    env: Optional[Mapping[str, str]] = None,
    kernel: Optional[Any] = None,
    kernel_helper: Optional[Sequence[str]] = None,
    audit_path: Optional[str] = None,
    require_kernel: bool = True,
    allow_privileged_agent: bool = False,
    allow_grant_without_landlock: bool = False,
    grant_file: Optional[str] = None,
    allow_any_grant_issuer: bool = False,
    notice: Optional[Callable[[str], None]] = None,
    agent_env: Optional[Mapping[str, str]] = None,
) -> int:
    """Run a command inside the fence and return its exit code.

    The calling process stays outside the fence and waits. The command runs in
    a child process that fences itself and then becomes the command, so the
    fence is in place before the command's first instruction.

    Args:
        command: The program and its arguments. The program is looked up on
            ``PATH`` the way a shell would.
        policy: What the agent may reach. Defaults to the current folder.
        allow_unfenced: Run the command even when this machine cannot enforce
            the fence. The report then says ``"fenced": false``.
        report_path: Where to write a JSON record of the fence that was
            applied. Must be outside every path the agent can write.
        env: Environment for the agent. Defaults to this process's.
        kernel: A :class:`vouch.tools.kernel_enforce.KernelPlan`: the checked
            grants whose rules the kernel enforces on the agent's tree.
        kernel_helper: The ``vouch-ebpf`` helper command. Defaults to
            :func:`vouch.tools.kernel_enforce.find_helper`.
        audit_path: Where to write every kernel decision as one JSON line.
            Must be outside every path the agent can write. Needs ``kernel``.
        require_kernel: With ``kernel``, refuse to run unless the kernel
            enforces both the file and the connection rules (the default).
            False runs on with what this machine can do, and says so.
        allow_privileged_agent: With ``kernel``, run even when the launcher,
            and so the agent, runs as administrator or holds capabilities.
            Kernel rules cannot hold back such an agent, so this is refused
            unless asked for.
        allow_grant_without_landlock: With ``kernel`` and ``allow_unfenced``,
            run even when this machine cannot apply the Landlock fence. The
            fence also keeps the agent from reaching into the user's other
            processes (tracing them, reading their memory, taking their open
            files) where the kernel does not run BPF security programs, so
            this is refused unless asked for.
        grant_file: With ``kernel``, the file the grants were read from. It
            is refused when it sits where the agent can write (the workspace,
            the temporary folder or a read-write path, with every symbolic
            link on the way followed), because the agent could then swap the
            grant used by the next run.
        allow_any_grant_issuer: Accept ``grant_file`` wherever it sits. For
            a grant the user signed for this run alone.
        notice: Called with a plain sentence when the agent changed the
            workspace's git files that make git run commands, and when kernel
            enforcement is off, partly off, or ended early. Defaults to a
            logged warning.
        agent_env: Settings put into the agent's environment after the
            secret ones are removed, for what is the agent's own, such as
            the key of an identity made for this run alone (``vouch job``
            does this). Never pass the user's own key here.

    Returns:
        The command's exit code, or 128 plus the signal number when a signal
        ended it. If the kernel helper stops while the agent runs, the agent
        is stopped at once (usually 137) and the report says the kernel
        enforcement ended early.

    Raises:
        FenceUnavailableError: The fence cannot be enforced here and
            ``allow_unfenced`` is False (or, with ``kernel``,
            ``allow_grant_without_landlock`` is False), or kernel enforcement
            is off or partly off and ``require_kernel`` is True.
        KernelRefusedError: The helper refused the grants or their digests.
        FenceError: The policy was refused or a path cannot be used, or, with
            ``kernel``, standard input, output or error is a socket other
            than a connected local (Unix) one, or ``grant_file`` sits where
            the agent can write.
        FenceCommandNotFoundError: The command does not exist.
        FenceStartError: The fenced process could not start the command.
    """
    policy = policy if policy is not None else FencePolicy()
    argv = [str(part) for part in command]
    if not argv:
        raise FenceCommandNotFoundError("no command given")
    if audit_path is not None and kernel is None:
        raise FenceError("an audit file records kernel decisions, so it needs a grant")
    if kernel is not None and not allow_privileged_agent:
        privilege = _privilege()
        if privilege:
            raise FenceError(
                "the agent would run %s, and kernel rules cannot hold back such an agent; "
                "run vouch run as an ordinary user (only the vouch-ebpf helper needs "
                "administrator rights)" % privilege
            )
    if kernel is not None and policy.allow_local_services:
        raise FenceError(
            "local services stay closed with a grant: its kernel rules refuse local (Unix) sockets"
        )
    if kernel is not None or not policy.allow_local_services:
        # A socket handed in on standard input, output or error is one the
        # agent did not make, so the filter never sees it being made.
        _refuse_socket_stdio(grant=kernel is not None)
    environ = dict(os.environ if env is None else env)

    abi_kernel = landlock_abi()
    abi_used = min(abi_kernel, MAX_LANDLOCK_ABI)
    if abi_used == 0:
        if not allow_unfenced:
            raise FenceUnavailableError(
                "this machine cannot enforce the fence (it needs Linux 5.13 or newer "
                "with Landlock enabled)"
            )
        if kernel is not None and not allow_grant_without_landlock:
            raise FenceUnavailableError(
                "kernel rules from a grant also rely on the Landlock fence, which this "
                "machine cannot apply: without it, where the kernel does not run BPF "
                "security programs, nothing keeps the agent from tracing the user's other "
                "processes, reading their memory or taking their open files. Pass "
                "--grant-without-landlock to run anyway"
            )
        logger.warning("running without a fence: this machine cannot enforce one")

    launch_cwd = os.getcwd()
    temp_dir = tempfile.mkdtemp(prefix="vouch-run-")
    ruleset_fd: Optional[int] = None
    session: Any = None
    audit: Optional[Any] = None
    syscall_filter: Any = None
    _filter_settings: Dict[str, Any] = {}
    launcher = (os.getpid(), os.getpgrp())
    try:
        prepared = _prepare(policy, abi_used, temp_dir, environ)
        try:
            plan, child_env = _make_plan(
                prepared, policy, argv, environ, abi_kernel, abi_used, launch_cwd, temp_dir
            )
            if agent_env:
                child_env.update({str(k): str(v) for k, v in agent_env.items()})
            report_file = _checked_report_path(report_path, prepared)
            audit_file = _checked_report_path(audit_path, prepared)
            if kernel is not None and grant_file is not None and not allow_any_grant_issuer:
                _check_grant_file(grant_file, prepared, _kernel_writable_paths(kernel))
            scoped = 0
            if abi_kernel >= _LANDLOCK_SCOPE_ABI:
                scoped = _LANDLOCK_SCOPE_SIGNAL
                if not policy.allow_local_services:
                    scoped |= _LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET
            if abi_used:
                ruleset_fd = _build_ruleset(prepared, abi_used, scoped)
        finally:
            _close_prepared(prepared)

        if audit_file is not None:
            audit = _open_audit(audit_file)
        breaker = kernel is not None and kernel.breaker
        if kernel is not None:
            session = _start_kernel(kernel, kernel_helper, audit, require_kernel, notice)
            files_on = session.enforced and session.ready.get("files") == "on"
            _filter_settings = dict(
                fallback=not files_on,
                launcher=launcher,
                core_limit=breaker,
            )
            syscall_filter = _syscall_filter(**_filter_settings)
            if syscall_filter is None:
                # The filter keeps the agent away from the launcher and the
                # supervisor, refuses changing a file's owner, and stands in
                # for the kernel's socket checks where those are off.
                message = (
                    "the system call filter that goes with kernel enforcement is written "
                    "for x86-64 and 64-bit Arm only"
                )
                if require_kernel:
                    session.finish()
                    raise FenceUnavailableError("kernel enforcement is partly off: " + message)
                if files_on:
                    message += (
                        "; the agent can signal the run's supervisor, and change the owner "
                        "of files the grant lets it write"
                    )
                else:
                    message += "; local sockets are not refused"
                (notice or logger.warning)(message)
        elif ruleset_fd is not None:
            # Without a grant: what Landlock does not check (see _syscall_filter).
            _filter_settings = dict(
                fallback=False,
                grant=False,
                local_services=policy.allow_local_services,
                launcher=launcher,
            )
            syscall_filter = _syscall_filter(**_filter_settings)
            if syscall_filter is None and not policy.allow_local_services:
                raise FenceUnavailableError(
                    "the system call filter that closes local services (Unix sockets) "
                    "is written for x86-64 and 64-bit Arm only; on this machine pass "
                    "--allow-local-services to run with the Landlock fence alone"
                )

        report = plan.to_dict()
        if session is None and ruleset_fd is not None:
            report["syscallFilter"] = "off" if syscall_filter is None else "fence"
            report["localServices"] = policy.allow_local_services or syscall_filter is None
            if scoped:
                report["landlockScopes"] = _scope_names(scoped)
        if session is not None:
            report["kernel"] = session.report()
            report["kernel"]["issuerPinned"] = bool(getattr(kernel, "issuer_pinned", False))
            report["kernel"]["syscallFilter"] = (
                "off" if syscall_filter is None else ("fallback" if not files_on else "on")
            )
            if scoped:
                report["kernel"]["landlockScopes"] = _scope_names(scoped)
        report["startedAt"] = _now()
        if report_file is not None:
            _write_report(report_file, report)

        git_before = _git_fingerprint(plan.workspace)
        if syscall_filter is not None:
            filter_settings = dict(_filter_settings)

            def syscall_filter(supervisor: Optional[int]) -> Optional[bytes]:
                # None: the agent runs in a PID namespace of its own.
                settings = dict(filter_settings, supervisor=supervisor)
                if supervisor is None:
                    settings["launcher"] = None
                return _syscall_filter(**settings)

        place = session.place if session is not None and session.enforced else None
        on_exit = session.agent_ended if session is not None and session.enforced else None
        outcome: Dict[str, Any] = {}
        try:
            exit_code = _spawn_and_wait(
                ruleset_fd,
                plan.workspace,
                plan.executable,
                argv,
                child_env,
                place,
                syscall_filter,
                on_exit,
                no_new_privs=kernel is not None and sys.platform.startswith("linux"),
                outcome=outcome,
                no_core_dumps=breaker,
            )
        except OSError as exc:
            raise FenceStartError(str(exc))
        if outcome.get("isolation"):
            report["processIsolation"] = outcome["isolation"]
        if outcome.get("supervisorLost"):
            report["supervisorLost"] = True
            (notice or logger.warning)(
                "the process that watches the agent's processes ended early; anything "
                "the agent started may still be running"
            )
        if outcome.get("leftovers"):
            report["leftoverProcessesEnded"] = outcome["leftovers"]
            (notice or logger.warning)(
                "the agent left %d process(es) running when it ended; they were stopped"
                % outcome["leftovers"]
            )

        if session is not None:
            session.finish()
            kept = {
                k: report["kernel"].get(k)
                for k in ("issuerPinned", "syscallFilter", "landlockScopes")
            }
            report["kernel"] = session.report()
            report["kernel"].update({k: v for k, v in kept.items() if v is not None})
            if session.lost:
                (notice or logger.warning)(
                    "kernel enforcement ended early: %s, so the agent was stopped"
                    % session.lost_reason
                )
            elif session.unconfirmed:
                (notice or logger.warning)(
                    "the vouch-ebpf helper did not confirm that it ended the agent's tree; "
                    "what was left of it has been ended, and the report does not count "
                    "the run as enforced"
                )
            if session.audit_error is not None:
                (notice or logger.warning)(
                    "the audit file is incomplete: writing it failed (%s), so later kernel "
                    "decisions are missing from it; the report counts the decisions"
                    % session.audit_error
                )
            unreported = (report["kernel"].get("stats") or {}).get("unreportedDenials") or 0
            if unreported:
                (notice or logger.warning)(
                    "%d kernel refusals were made but not written out (the queue was full); "
                    "the report counts them" % unreported
                )
            trip = session.first_trip
            if trip is not None:
                (notice or logger.warning)(_breaker_trip_notice(trip, report["kernel"]))
        try:
            _report_git(git_before, plan.workspace, report, notice)
        finally:
            if report_file is not None:
                report["endedAt"] = _now()
                report["exitCode"] = exit_code
                _write_report(report_file, report)
        return exit_code
    finally:
        if session is not None:
            session.finish()
        if audit is not None:
            audit.close()
        if ruleset_fd is not None:
            os.close(ruleset_fd)
        shutil.rmtree(temp_dir, ignore_errors=True)


def _scope_names(scoped: int) -> List[str]:
    names = []
    if scoped & _LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET:
        names.append("abstract-unix-socket")
    if scoped & _LANDLOCK_SCOPE_SIGNAL:
        names.append("signal")
    return names


# Git runs commands named in a repository's git folder (its configuration,
# hooks, and the folders its commondir, gitdir file, submodules and linked
# worktrees point to), in files its configuration includes, and in the folder
# core.hooksPath names. vouch run records those that sit inside the
# workspace, for every repository in it, before the agent starts and after it
# ends: first the files that make git run something, then the rest of each
# git folder. The parts of a git folder that hold only data (objects, logs,
# refs, the index) are left out. One budget bounds the whole check: time,
# configuration files read, and files recorded. When the check cannot finish
# (out of budget, a folder it cannot list, any error), it says so, and the
# launcher tells the user to treat the git files as changed.
_GIT_DATA = frozenset({"objects", "logs", "refs", "lfs"})
_GIT_READ_LIMIT = 1 << 20  # bytes read from one file
_GIT_FILE_LIMIT = 20000  # files recorded, after the ones that run commands
_GIT_CONFIG_LIMIT = 2000  # configuration files read
_GIT_TIME_LIMIT = 15.0  # seconds for one check
_GIT_BYTES_LIMIT = 64 << 20  # bytes read for one check
_GIT_PARTIAL = "(more than vouch run checks)"
_GIT_FAILED = "(the check could not finish)"


class _GitBudgetSpent(Exception):
    """The git check ran out of time or configuration reads."""


def _file_digest(path: str, budget: Optional[List[int]] = None) -> str:
    """A short record of one file, read without following a link, without
    blocking on a pipe or device, and at most ``_GIT_READ_LIMIT`` bytes, and
    no more than ``budget[0]`` bytes, which it lowers by what it reads."""
    try:
        st = os.lstat(path)
    except OSError as exc:
        return "missing:%d" % exc.errno
    if stat.S_ISLNK(st.st_mode):
        try:
            return "link:" + os.readlink(path)
        except OSError as exc:
            return "link-unreadable:%d" % exc.errno
    if not stat.S_ISREG(st.st_mode):
        return "type:%o mode:%o" % (stat.S_IFMT(st.st_mode), stat.S_IMODE(st.st_mode))
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    try:
        fd = os.open(path, flags | getattr(os, "O_CLOEXEC", 0))
    except OSError as exc:
        return "unreadable:%d" % exc.errno
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return "type:%o" % stat.S_IFMT(st.st_mode)
        digest = hashlib.sha256()
        left = _GIT_READ_LIMIT
        if budget is not None:
            left = min(left, budget[0])
            if left <= 0 and st.st_size > 0:
                raise _GitBudgetSpent("bytes read")
        while left > 0:
            chunk = os.read(fd, min(left, 65536))
            if not chunk:
                break
            digest.update(chunk)
            left -= len(chunk)
            if budget is not None:
                budget[0] -= len(chunk)
        return "mode:%o size:%d sha256:%s" % (
            stat.S_IMODE(st.st_mode),
            st.st_size,
            digest.hexdigest(),
        )
    except OSError as exc:
        return "unreadable:%d" % exc.errno
    finally:
        os.close(fd)


def _read_small(path: str) -> str:
    """The start of a small text file, or "" when it cannot be read safely."""
    try:
        if not stat.S_ISREG(os.lstat(path).st_mode):
            return ""
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
        fd = os.open(path, flags | getattr(os, "O_CLOEXEC", 0))
    except OSError:
        return ""
    try:
        return os.read(fd, 65536).decode("utf-8", "replace")
    except OSError:
        return ""
    finally:
        os.close(fd)


def _git_config_entries(text: str) -> List[Tuple[str, str, str]]:
    """(section, key, value) for each entry of a git configuration file,
    sections and keys in lower case (subsections kept)."""
    entries: List[Tuple[str, str, str]] = []
    section = ""
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line[0] in "#;":
            continue
        if line.startswith("["):
            end = line.find("]")
            if end < 0:
                continue
            header = line[1:end].strip()
            if '"' in header:
                name, _, sub = header.partition('"')
                section = name.strip().lower() + "." + sub.rsplit('"', 1)[0]
            else:
                section = header.lower()
            line = line[end + 1 :].strip()
            if not line or line[0] in "#;":
                continue
        key, sep, value = line.partition("=")
        value = value.strip() if sep else "true"
        if value.startswith('"'):
            value = value[1:].split('"', 1)[0]
        else:
            for mark in (" #", " ;", "\t#", "\t;"):
                value = value.split(mark, 1)[0]
        entries.append((section, key.strip().lower(), value.strip()))
    return entries


class _GitWatch:
    """Collects the record of the workspace's git files, within one budget."""

    def __init__(self, workspace: str, time_limit: float = _GIT_TIME_LIMIT) -> None:
        import time

        self.clock = time.monotonic
        self.deadline = self.clock() + time_limit
        self.workspace = os.path.realpath(workspace)
        self.out: Dict[str, str] = {}
        self.configs: Set[str] = set()
        self.reads = 0
        self.bytes = [_GIT_BYTES_LIMIT]
        self.partial = False

    def tick(self) -> None:
        if self.clock() > self.deadline:
            raise _GitBudgetSpent("time")

    def inside(self, path: str) -> bool:
        return _is_within(os.path.realpath(path), self.workspace)

    def record(self, path: str, runs_commands: bool = False) -> None:
        """Record one file. Those that make git run something are always
        recorded; the rest only while the file count allows."""
        self.tick()
        if not os.path.lexists(path):
            # A file that is not there is left out: one that appears later
            # shows up as a change.
            return
        if not _is_within(os.path.realpath(os.path.dirname(path)), self.workspace):
            return
        key = os.path.relpath(path, self.workspace)
        if key in self.out:
            return
        if not runs_commands and len(self.out) >= _GIT_FILE_LIMIT:
            self.partial = True
            return
        self.out[key] = _file_digest(path, self.bytes)

    def listing(self, folder: str) -> List[Any]:
        """The entries of one folder, sorted; a folder that cannot be listed
        makes the check partial."""
        self.tick()
        try:
            with os.scandir(folder) as entries:
                return sorted(entries, key=lambda entry: entry.name)
        except FileNotFoundError:
            return []
        except OSError:
            self.partial = True
            return []

    def files(self, top: str, runs_commands: bool = False, data: bool = True) -> None:
        """Record every file under ``top`` without following links, leaving
        out the data parts of any git folder in it (unless ``data``)."""
        if not self.inside(top):
            return
        if not os.path.isdir(top) or os.path.islink(top):
            self.record(top, runs_commands)
            return
        stack = [top]
        while stack:
            here = stack.pop()
            entries = self.listing(here)
            git_folder = any(e.name == "HEAD" for e in entries)
            folders = []
            for entry in entries:
                path = os.path.join(here, entry.name)
                try:
                    is_dir = entry.is_dir(follow_symlinks=False)
                except OSError:
                    self.partial = True
                    continue
                if is_dir:
                    if git_folder and not data and entry.name in _GIT_DATA:
                        continue
                    folders.append(path)
                elif not (git_folder and not data and entry.name == "index"):
                    self.record(path, runs_commands)
            stack.extend(reversed(folders))

    def config(self, path: str, worktree: str) -> None:
        """Follow core.hooksPath and the include paths of one configuration
        file, and of every file it includes, to what they name inside the
        workspace. Each file is read once, however it is named."""
        stack = [(path, 0)]
        while stack:
            current, depth = stack.pop()
            self.tick()
            real = os.path.realpath(current)
            if depth > 10 or real in self.configs:
                continue
            self.configs.add(real)
            self.reads += 1
            if self.reads > _GIT_CONFIG_LIMIT:
                raise _GitBudgetSpent("configuration reads")
            if self.inside(current):
                self.record(current, True)
            for section, key, value in _git_config_entries(_read_small(current)):
                if not value:
                    continue
                target = os.path.expanduser(value)
                if section == "core" and key == "hookspath":
                    if not os.path.isabs(target):
                        target = os.path.join(worktree, target)
                    self.files(target, True)
                elif key == "path" and (section == "include" or section.startswith("includeif.")):
                    if not os.path.isabs(target):
                        target = os.path.join(os.path.dirname(current), target)
                    stack.append((target, depth + 1))

    def git_folders(self, gitdir: str) -> List[str]:
        """A git folder and those inside it that git also treats as git
        folders: submodules (modules/...) and linked worktrees."""
        found = []
        stack = [gitdir]
        while stack:
            here = stack.pop()
            if not self.inside(here) and here != gitdir:
                continue
            found.append(here)
            for sub in ("modules", "worktrees"):
                parent = os.path.join(here, sub)
                if not os.path.isdir(parent) or os.path.islink(parent) or not self.inside(parent):
                    continue
                walk = [parent]
                while walk:
                    folder = walk.pop()
                    for entry in self.listing(folder):
                        path = os.path.join(folder, entry.name)
                        if not entry.is_dir(follow_symlinks=False):
                            continue
                        if os.path.lexists(os.path.join(path, "HEAD")):
                            stack.append(path)
                        else:
                            walk.append(path)
        return found

    def commands(self, gitdir: str, worktree: str) -> List[str]:
        """Record the files of one git folder that make git run something,
        and return the git folders found, for the full record later."""
        folders = []
        for folder in self.git_folders(gitdir):
            folders.append(folder)
            for name in ("config", "config.worktree", "commondir", "gitdir"):
                self.record(os.path.join(folder, name), True)
            self.files(os.path.join(folder, "hooks"), True)
            self.files(os.path.join(folder, "info"), True)
            for name in ("config", "config.worktree"):
                self.config(os.path.join(folder, name), worktree)
            common = _read_small(os.path.join(folder, "commondir")).strip()
            if common:
                target = common if os.path.isabs(common) else os.path.join(folder, common)
                if self.inside(target):
                    folders.append(target)
                    for name in ("config", "config.worktree"):
                        self.record(os.path.join(target, name), True)
                    self.files(os.path.join(target, "hooks"), True)
                    self.config(os.path.join(target, "config"), worktree)
        return folders

    def repositories(self) -> List[str]:
        """Every .git entry in the workspace (a folder or a file), at any
        depth, without following links."""
        found = []
        stack = [self.workspace]
        while stack:
            here = stack.pop()
            folders = []
            for entry in self.listing(here):
                path = os.path.join(here, entry.name)
                if entry.name == ".git":
                    found.append(path)
                    continue
                try:
                    if entry.is_dir(follow_symlinks=False):
                        folders.append(path)
                except OSError:
                    self.partial = True
            stack.extend(reversed(folders))
        return found

    def run(self) -> Dict[str, str]:
        repos = self.repositories()
        later: List[str] = []
        # First, for every repository, what makes git run something.
        for dotgit in repos:
            worktree = os.path.dirname(dotgit)
            self.record(dotgit, True)
            self.record(os.path.join(worktree, ".gitmodules"), True)
            if os.path.isdir(dotgit) and not os.path.islink(dotgit):
                later.extend(self.commands(dotgit, worktree))
                continue
            # A .git file names the git folder (linked worktrees, submodules).
            text = _read_small(dotgit).strip()
            if text.startswith("gitdir:"):
                target = text[len("gitdir:") :].strip()
                if not os.path.isabs(target):
                    target = os.path.join(worktree, target)
                if self.inside(target):
                    later.extend(self.commands(target, worktree))
        # The user's own configuration can point core.hooksPath at a folder in
        # a repository's work tree.
        home = os.path.expanduser("~")
        xdg = os.environ.get("XDG_CONFIG_HOME") or os.path.join(home, ".config")
        for path in (
            os.path.join(home, ".gitconfig"),
            os.path.join(xdg, "git", "config"),
            "/etc/gitconfig",
        ):
            if os.path.isfile(path):
                for dotgit in repos:
                    self.config(path, os.path.dirname(dotgit))
                    self.configs.discard(os.path.realpath(path))
        # Then the rest of each git folder.
        for folder in later:
            self.files(folder, data=False)
        if self.partial:
            self.out[_GIT_PARTIAL] = "1"
        return self.out


def _git_fingerprint(workspace: str, time_limit: float = _GIT_TIME_LIMIT) -> Dict[str, str]:
    """A record of every file in the workspace that can make git run a
    command: for each repository in it, its git folder (without objects,
    logs, refs and the index), its submodules' and worktrees' git folders,
    a .git file and the folder it names, the commondir folder,
    .gitmodules, and the files and folders that core.hooksPath and include
    paths name inside the workspace. When the check cannot finish, the
    record says so (``_GIT_PARTIAL``, or ``_GIT_FAILED`` with the reason)."""
    watch = _GitWatch(workspace, time_limit)
    try:
        return watch.run()
    except _GitBudgetSpent as exc:
        watch.out[_GIT_FAILED] = "out of %s" % exc
    except Exception as exc:  # any failure: the check did not finish
        watch.out[_GIT_FAILED] = type(exc).__name__
    return watch.out


def _git_changes(before: Mapping[str, str], after: Mapping[str, str]) -> List[str]:
    """The watched git files that were added, changed or removed."""
    return sorted(
        name
        for name in set(before) | set(after)
        if name not in (_GIT_PARTIAL, _GIT_FAILED) and before.get(name) != after.get(name)
    )


def _report_git(
    before: Mapping[str, str],
    workspace: str,
    report: Dict[str, Any],
    notice: Optional[Callable[[str], None]],
) -> None:
    """Compare the workspace's git files with ``before``, and tell the user
    what changed, or that the check could not finish."""
    say = notice or logger.warning
    after = _git_fingerprint(workspace)
    changed = _git_changes(before, after)
    if changed:
        report["gitChanged"] = changed
        # The files that make git run something first.
        first = sorted(
            changed,
            key=lambda name: (
                not (
                    os.path.basename(name)
                    in (".git", ".gitmodules", "config", "config.worktree", "commondir", "gitdir")
                    or "/hooks/" in name
                ),
                name,
            ),
        )
        shown = ", ".join(first[:6])
        if len(changed) > 6:
            shown += " and %d more (listed in the report)" % (len(changed) - 6)
        say(
            "the agent changed %s in the workspace. Git runs commands named in "
            "these files (hooks, core.fsmonitor, filters) the next time you use git "
            "there, outside the fence: check them before you do" % shown
        )
    unfinished = [
        why
        for record in (before, after)
        for why in (record.get(_GIT_FAILED), "partial" if _GIT_PARTIAL in record else None)
        if why
    ]
    if unfinished:
        report["gitCheck"] = "incomplete: " + ", ".join(sorted(set(unfinished)))
        say(
            "could not check the workspace's git files (%s); treat them as changed: "
            "check .git and any hooks or included files before you run git in the "
            "workspace" % ", ".join(sorted(set(unfinished)))
        )


_STREAM_NAMES = {0: "standard input", 1: "standard output", 2: "standard error"}


def _refuse_socket_stdio(fds: Sequence[int] = (0, 1, 2), grant: bool = True) -> None:
    """Refuse a socket on the agent's standard streams, other than a
    connected local (Unix) socket such as a link to the system journal.

    The agent inherits these descriptors, and the system call filter never
    sees such a socket being made: an unconnected local socket could reach a
    local service. With a grant, a socket made outside the agent's tree is
    not one the kernel rules saw being made either: connections already open
    on it, and an unconnected local socket's inbox, are outside the rules.

    Raises:
        FenceError: One of ``fds`` is such a socket.
    """
    for fd in fds:
        try:
            if not stat.S_ISSOCK(os.fstat(fd).st_mode):
                continue
        except OSError:
            continue
        family, connected, listening = -1, False, True
        copy = os.dup(fd)
        try:
            sock = socket.socket(fileno=copy)
        except OSError:
            os.close(copy)
        else:
            try:
                family = sock.family
                listening = bool(sock.getsockopt(socket.SOL_SOCKET, socket.SO_ACCEPTCONN))
                try:
                    sock.getpeername()
                    connected = True
                except OSError:
                    connected = False
            finally:
                sock.close()
        if family == socket.AF_UNIX and connected and not listening:
            continue
        name = _STREAM_NAMES.get(fd, "descriptor %d" % fd)
        if not grant:
            raise FenceError(
                "%s is a socket made outside the fence, through which the agent could "
                "reach a local service; give the agent a terminal, a pipe or a file "
                "instead, or pass --allow-local-services" % name
            )
        raise FenceError(
            "%s is a socket made outside the agent's tree, which the grant's "
            "connection rules cannot judge; give the agent a terminal, a pipe or a "
            "file instead" % name
        )


def _privilege() -> str:
    """Say how this process is privileged, or return "" when it is not."""
    if os.geteuid() == 0:
        return "as administrator (root)"
    try:
        with open("/proc/self/status", "r", encoding="ascii") as handle:
            for line in handle:
                if line.startswith("CapEff:") and int(line.split()[1], 16) != 0:
                    return "with capabilities (%s)" % line.split()[1]
    except (OSError, ValueError, IndexError):
        pass
    return ""


def _open_audit(path: str) -> Any:
    """Open the audit file for JSON lines, refusing to follow a link."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags, 0o600)
    return os.fdopen(fd, "w", encoding="utf-8")


def _label_list(labels: Any) -> str:
    return ", ".join(labels) if labels else "nothing"


def _breaker_trip_notice(trip: Dict[str, Any], kernel_report: Dict[str, Any]) -> str:
    """What to tell the operator when the two-of-three breaker refused an
    operation: the agent only saw "operation not permitted"."""
    trips = (kernel_report.get("breaker") or {}).get("trips")
    return (
        "the two-of-three breaker refused %s of the agent's operations (the agent saw "
        '"operation not permitted"). The first would have added %s to what the agent\'s '
        "tree already held (%s), making all three of private_data, untrusted_input and "
        "exfiltration. To let it run, drop that label from the grant entry the agent "
        "needed, or split the job into two runs that each need only two of the three; "
        "the audit file lists every refusal"
        % (
            trips if isinstance(trips, int) else "some",
            _label_list(trip.get("refused")),
            _label_list(trip.get("before")),
        )
    )


def _start_kernel(
    kernel: Any,
    helper: Optional[Sequence[str]],
    audit: Optional[Any],
    require: bool,
    notice: Optional[Callable[[str], None]],
) -> Any:
    """Start kernel enforcement, or say plainly why it is off."""
    from vouch.tools.kernel_enforce import KernelSession, find_helper

    command = list(helper) if helper else find_helper()
    session = KernelSession.start(kernel, command, audit=audit)
    status = {
        "type": "status",
        "time": _now(),
        "kernelEnforcement": "on" if session.enforced else "off",
        "ruleSetDigests": list(kernel.digests),
    }
    breaker = kernel.breaker
    if breaker:
        status["breaker"] = session.ready.get("breaker", "off") if session.enforced else "off"
        if session.enforced:
            status["breakerStart"] = session.ready.get("breakerStart")
    if session.enforced:
        status["files"] = session.ready.get("files")
        status["network"] = session.ready.get("network")
        if session.ready.get("files") != "on":
            status["filesReason"] = session.ready.get("filesReason")
    else:
        status["reason"] = session.reason
    if audit is not None:
        audit.write(json.dumps(status, sort_keys=True) + "\n")
        audit.flush()
    if not session.enforced:
        if require:
            raise FenceUnavailableError(
                "kernel enforcement is off: %s. Pass --kernel-optional to run with the "
                "Landlock fence alone" % session.reason
            )
        (notice or logger.warning)(
            "kernel enforcement is off: %s. The grant's rules are not enforced by the "
            "kernel. The Landlock fence governs files, and a system call filter refuses "
            "local (Unix) sockets, listening and socket kinds other than TCP and UDP."
            % session.reason
            + (
                " The grant's two-of-three breaker is off too: nothing counts private "
                "data, untrusted content and ways out."
                if breaker
                else ""
            )
        )
    elif breaker and session.ready.get("breaker") != "on":
        # The helper refuses a labeled chain it cannot count, so this is a
        # helper that does not know the breaker.
        session.finish()
        raise FenceUnavailableError(
            "kernel enforcement is partly off: the vouch-ebpf helper does not run the "
            "grant's two-of-three breaker; install a newer vouch-ebpf"
        )
    elif session.ready.get("files") != "on":
        if require:
            session.finish()
            raise FenceUnavailableError(
                "kernel file rules are off: %s. Pass --kernel-optional to run with "
                "connection rules only" % session.ready.get("filesReason")
            )
        (notice or logger.warning)(
            "kernel file rules are off: %s. The grant's connection rules are enforced. "
            "The Landlock fence governs files, not the grant's file rules, and a system "
            "call filter refuses local (Unix) sockets, listening and socket kinds other "
            "than TCP and UDP." % session.ready.get("filesReason")
        )
    if session.enforced and breaker and session.ready.get("breaker") == "on":
        start = session.ready.get("breakerStart") or []
        if kernel.breaker_start is None:
            from vouch.tools.kernel_enforce import describe_streams

            streams = describe_streams(session.streams)
            if start:
                said = (
                    "the two-of-three breaker counts %s from the start: the agent's standard "
                    "streams already give it that (%s). If they carry nothing private, "
                    "untrusted or outgoing, pass --breaker-start none"
                    % (_label_list(start), streams)
                )
            else:
                said = (
                    "the two-of-three breaker counts nothing from the start (%s). If a "
                    "program drives this terminal, use --breaker-start "
                    "untrusted_input,exfiltration" % (streams or "no open streams")
                )
            (notice or logger.warning)(said)
        for warning in session.ready.get("breakerWarnings") or []:
            (notice or logger.warning)(str(warning))
    return session
