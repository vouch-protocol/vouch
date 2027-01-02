"""Kernel enforcement for ``vouch run``: rules from a signed grant, applied by
the kernel to the agent's whole process tree.

The Landlock fence in :mod:`vouch.tools.fence` is a rule list the agent
applies to itself. This module adds a second layer that the operating system
keeps from outside the agent: small checking programs (eBPF) that the kernel
runs before a file is opened, created, removed or renamed, and before a
connection is made. The rules come from the grant's ``kernelScope``
(see :mod:`vouch.tools.kernel_rules`), so anyone who holds the grant can
recompute exactly what was enforced.

Loading kernel programs needs administrator rights, so the work is done by a
separate helper, ``vouch-ebpf``, written in Go. The launcher talks to it over
its standard input and output:

1. The launcher checks each grant's signature and the chain between grants,
   compiles the rule sets and sends the grants with their digests.
2. The helper compiles every grant again and refuses a digest that does not
   match, or a grant that allows more than the one above it. It makes one
   control group (cgroup) per grant, nested like the chain, loads the rules,
   and answers "ready". On a machine that cannot enforce it answers "off",
   and the launcher keeps the Landlock fence alone and says so.
3. The launcher starts the agent, asks the helper to place it in the deepest
   cgroup, and only then lets it run its first instruction. The helper moves
   only a direct child of the launcher that runs as the same user.
4. When the agent exits, the launcher closes the helper's input. The helper
   ends anything left in the tree, writes the last decisions and removes the
   tree. The helper runs in a session of its own and ignores interrupt,
   hang-up and terminate signals, so only the launcher ends it. If it is
   killed outright, the kernel drops its programs; the launcher sees its
   output end, stops the agent's whole tree at once (through the root
   group's ``cgroup.kill``, which the helper hands to the launcher's user)
   and records that enforcement ended early. The same happens if the launcher cannot go on reading the helper.
   A helper that ends without confirming that it ended the tree leaves the
   run recorded as not enforced, and the launcher ends what is left.

When any grant labels its entries (private_data, untrusted_input, exfiltration), the helper
also runs the two-of-three breaker over the whole tree: any two of the three
pass, and the operation that would add the third is refused. The agent's
standard streams are open before its first instruction, so the launcher
tells the helper what they already give it (see :func:`stdio_labels`).

Every decision the kernel makes can be written to an audit file, one JSON
line per decision. If writing it fails (a full disk, say), the launcher goes
on reading the helper and the report says the audit file is incomplete.
"""

from __future__ import annotations

import json
import os
import queue
import shlex
import shutil
import signal
import stat
import subprocess
import tempfile
import threading
import time
from dataclasses import dataclass, field
from typing import IO, Any, Dict, List, Optional, Sequence, Tuple

from vouch.tools.kernel_rules import (
    LABELS,
    LABEL_EXFILTRATION,
    LABEL_PRIVATE_DATA,
    LABEL_UNTRUSTED_INPUT,
    KIND_FILE,
    KernelRuleError,
    _covers,
    breaker_on,
    chain_breaker_on,
    check_narrower,
    compile_grant,
    rule_set_digest,
    tree_file_labels,
)

__all__ = [
    "HELPER_ENV",
    "KernelPlan",
    "KernelRefusedError",
    "KernelSession",
    "find_helper",
    "load_grant_file",
    "plan_kernel",
    "stdio_labels",
    "stdio_streams",
]

#: Environment variable naming the helper command, for example
#: ``sudo -n /usr/local/bin/vouch-ebpf``.
HELPER_ENV = "VOUCH_EBPF_HELPER"

_START_TIMEOUT = 60.0
_PLACE_TIMEOUT = 15.0
_END_TIMEOUT = 30.0


# How long to wait for the agent's tree to empty after ``cgroup.kill``, and
# how often to look.
_KILL_WAIT = 2.0
_KILL_POLL = 0.015


class KernelRefusedError(ValueError):
    """The grants, or the rules compiled from them, were refused."""


@dataclass(frozen=True)
class KernelPlan:
    """The grants to enforce, checked and compiled.

    Attributes:
        grants: The grant chain, root first.
        rule_sets: The rule set compiled from each grant.
        digests: The digest of each rule set.
        issuers: The issuer of each grant.
        status_checked: Whether each grant's credentialStatus (where it has
            one) was checked against its issuer's status list.
        issuer_pinned: Whether the root grant had to come from an issuer
            the caller named. Without that, a grant from anyone verifies, and
            whoever can write the grant file chooses the rules.
    """

    grants: List[Dict[str, Any]]
    rule_sets: List[Dict[str, Any]]
    digests: List[str]
    issuers: List[str]
    status_checked: bool = True
    issuer_pinned: bool = False
    breaker_start: Optional[List[str]] = None
    #: True when any grant labels its entries, so the two-of-three breaker
    #: runs over the agent's tree.
    breaker: bool = False

    def to_dict(self) -> Dict[str, Any]:
        """The plan as a JSON-ready report."""
        out = {
            "statusChecked": self.status_checked,
            "issuerPinned": self.issuer_pinned,
            "profile": self.rule_sets[0]["profile"] if self.rule_sets else None,
            "grants": [
                {"issuer": issuer, "ruleSetDigest": digest, "ruleSet": rule_set}
                for issuer, digest, rule_set in zip(self.issuers, self.digests, self.rule_sets)
            ],
        }
        if self.breaker:
            out["breaker"] = True
            if self.breaker_start is not None:
                out["breakerStart"] = list(self.breaker_start)
        return out


def load_grant_file(path: str) -> List[Dict[str, Any]]:
    """Read a grant (one JSON object) or a grant chain (a list, root first)."""
    try:
        with open(os.path.expanduser(path), "r", encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, ValueError) as exc:
        raise KernelRefusedError("cannot read the grant %r: %s" % (path, exc))
    grants = data if isinstance(data, list) else [data]
    if not grants or not all(isinstance(g, dict) for g in grants):
        raise KernelRefusedError("the grant file must hold a grant or a list of grants")
    return grants


def _issuer(grant: Dict[str, Any]) -> str:
    issuer = grant.get("issuer")
    if isinstance(issuer, dict):
        issuer = issuer.get("id")
    return issuer if isinstance(issuer, str) else ""


def plan_kernel(
    grants: Sequence[Dict[str, Any]],
    *,
    trusted_issuer: Optional[str] = None,
    verify_signatures: bool = True,
    public_key: Optional[Any] = None,
    check_status: bool = True,
    status_fetch: Optional[Any] = None,
    breaker_start: Optional[Sequence[str]] = None,
) -> KernelPlan:
    """Check a grant chain and compile its kernel rules.

    Each grant's signature is checked with :func:`vouch.verify` (offline for a
    did:key issuer). A grant that carries a ``credentialStatus`` is checked
    against its issuer's status list too, and refused when it is revoked or
    suspended, or when the list cannot be read. In a chain, each grant must
    name the next grant's issuer as its delegatee and carry the digest of the
    grant above it, and each rule set must allow nothing the one above it
    does not.

    Args:
        grants: The grant chain, root first. A single grant is a chain of one.
        trusted_issuer: When given, the root grant must be issued by this DID,
            and the plan records the issuer as pinned. Without it any issuer
            is accepted, so callers that read the grant from a file should
            name one (``vouch run`` does unless told otherwise).
        verify_signatures: Check every grant's signature. Tests turn it off.
        public_key: The root issuer's public key, for an issuer whose DID
            cannot be resolved here.
        check_status: Check each grant's credentialStatus. Turn it off only
            for a machine that cannot reach the status lists; the plan then
            says the status was not checked.
        status_fetch: Optional ``url -> status list credential`` used in
            place of the built-in fetch (a local copy, for example).
        breaker_start: For grants with breaker labels, the labels the
            agent holds before it starts. None works them out from the
            launcher's standard streams when the helper starts
            (:func:`stdio_labels`).

    Raises:
        KernelRefusedError: A grant or its rules were refused.
    """
    from vouch.delegation.grants import PARENT_GRANT_DIGEST, grant_digest

    grants = list(grants)
    if not grants:
        raise KernelRefusedError("no grant given")
    if len(grants) > 8:
        raise KernelRefusedError("a grant chain may hold at most 8 grants")
    issuers = [_issuer(g) for g in grants]
    if trusted_issuer is not None and issuers[0] != trusted_issuer:
        raise KernelRefusedError(
            "the grant is issued by %r, not by %r" % (issuers[0], trusted_issuer)
        )
    if verify_signatures:
        import vouch

        for i, grant in enumerate(grants):
            key = public_key if i == 0 else None
            # This code decides which issuers to trust: the root against
            # trusted_issuer above, and each later issuer as the delegatee the
            # grant before it names (below). A grant only narrows what the
            # fenced agent may do, so the signature check here is about the
            # grant being whole and unchanged.
            outcome = vouch.verify(
                grant,
                key,
                check_status=check_status,
                status_fetch=status_fetch,
                replay_store=False,
                require_pinned_did_key=False,
            )
            if not outcome[0]:
                reason = getattr(outcome, "reason", None) or "signature or validity window"
                raise KernelRefusedError(
                    "grant %d of %d does not verify (%s)" % (i + 1, len(grants), reason)
                )
    for i in range(1, len(grants)):
        intent = (grants[i - 1].get("credentialSubject") or {}).get("intent") or {}
        if intent.get("delegatee") != issuers[i]:
            raise KernelRefusedError(
                "grant %d names delegatee %r, but grant %d is issued by %r"
                % (i, intent.get("delegatee"), i + 1, issuers[i])
            )
        subject = grants[i].get("credentialSubject") or {}
        if subject.get(PARENT_GRANT_DIGEST) != grant_digest(grants[i - 1]):
            raise KernelRefusedError("grant %d is not bound to the grant before it" % (i + 1))

    rule_sets: List[Dict[str, Any]] = []
    chain_on = chain_breaker_on(grants)
    for i, grant in enumerate(grants):
        try:
            rule_set = compile_grant(grant, chain_breaker=chain_on)
        except KernelRuleError as exc:
            raise KernelRefusedError("grant %d: %s" % (i + 1, exc))
        if rule_sets:
            problem = check_narrower(rule_set, rule_sets[-1])
            if problem is not None:
                raise KernelRefusedError(
                    "grant %d allows more than grant %d: %s" % (i + 1, i, problem)
                )
        rule_sets.append(rule_set)
    start: Optional[List[str]] = None
    breaker = breaker_on(rule_sets)
    if breaker:
        if breaker_start is not None:
            start = sorted(set(breaker_start))
            for label in start:
                if label not in LABELS:
                    raise KernelRefusedError(
                        "%r is not a breaker label (the labels are private_data, untrusted_input "
                        "and exfiltration)" % label
                    )
            if len(start) == len(LABELS):
                raise KernelRefusedError("the breaker cannot start with all three labels")
    return KernelPlan(
        grants=grants,
        rule_sets=rule_sets,
        digests=[rule_set_digest(r) for r in rule_sets],
        issuers=issuers,
        status_checked=check_status and verify_signatures,
        issuer_pinned=trusted_issuer is not None and verify_signatures,
        breaker_start=start,
        breaker=breaker,
    )


def _is_null_device(st: os.stat_result) -> bool:
    try:
        null = os.stat(os.devnull)
    except OSError:
        return False
    return stat.S_ISCHR(st.st_mode) and st.st_rdev == null.st_rdev


_STREAM_NAMES = {0: "standard input", 1: "standard output", 2: "standard error"}


def stdio_streams(
    rule_sets: Sequence[Dict[str, Any]], fds: Sequence[int] = (0, 1, 2)
) -> List[Dict[str, Any]]:
    """What each of the launcher's standard streams gives the agent.

    The agent's streams are open before its first instruction, so no kernel
    check sees what passes through them. Each one counts:

    - a terminal, or /dev/null: nothing (the operator's own screen and
      keyboard);
    - a socket: ``untrusted_input`` and ``exfiltration`` (another party, both ways);
    - anything else (a pipe, a file, a folder, a device): ``untrusted_input``
      if the agent can read it, ``exfiltration`` if it can write it;
    - a regular file, a folder or a device, as the kernel would judge opening
      it: also the labels the tree's rule sets give its path. The path is the
      one it has now (``/proc/self/fd``), checked by device and inode. One
      that can't be tied to one path this way (deleted, a file with a second
      name, or whose path leads elsewhere or nowhere in this view) counts as
      ``private_data`` too, and so does one on a path that not every grant
      of the chain reaches, which the kernel would refuse to open. A deleted
      file that looks like a shell here-string or here-document says so;
    - a closed descriptor: nothing.

    Returns:
        One entry per open descriptor: ``fd``, ``name`` (for example
        "standard input"), ``what`` (what it is, in words), ``labels`` and,
        for a file, ``path``.
    """
    import fcntl

    out: List[Dict[str, Any]] = []
    for fd in fds:
        try:
            st = os.fstat(fd)
        except OSError:
            continue
        entry: Dict[str, Any] = {"fd": fd, "name": _STREAM_NAMES.get(fd, "descriptor %d" % fd)}
        out.append(entry)
        labels: set = set()
        if stat.S_ISSOCK(st.st_mode):
            entry.update(what="a socket", labels=[LABEL_EXFILTRATION, LABEL_UNTRUSTED_INPUT])
            continue
        if _is_null_device(st):
            entry.update(what="/dev/null", labels=[])
            continue
        try:
            if os.isatty(fd):
                entry.update(what="a terminal", labels=[])
                continue
        except OSError:
            pass
        try:
            mode = fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_ACCMODE
        except OSError:
            mode = os.O_RDWR
        if mode in (os.O_RDONLY, os.O_RDWR):
            labels.add(LABEL_UNTRUSTED_INPUT)
        if mode in (os.O_WRONLY, os.O_RDWR):
            labels.add(LABEL_EXFILTRATION)
        kind = _judged_kind(st)
        if kind:
            path, why = _file_path_of(fd, st)
            if path is None:
                labels.add(LABEL_PRIVATE_DATA)
                entry["what"] = "a %s that %s" % (kind, why)
            else:
                labels.update(tree_file_labels(rule_sets, path))
                entry.update(what="the %s %r" % (kind, path), path=path)
                reached = [_reaches(rule_set, path) for rule_set in rule_sets]
                if not all(reached):
                    # The kernel would refuse to open it, so it is judged
                    # the strict way.
                    labels.add(LABEL_PRIVATE_DATA)
                    entry["what"] += (
                        ": no grant reaches this path, so it counts as private data"
                        if not any(reached)
                        else ": not every grant of the chain reaches this path, so it "
                        "counts as private data"
                    )
        elif stat.S_ISFIFO(st.st_mode):
            entry["what"] = "a pipe"
        else:
            entry["what"] = "a device"
        entry["labels"] = sorted(labels)
    return out


def _reaches(rule_set: Dict[str, Any], path: str) -> bool:
    """True when a file rule of the grant covers the path."""
    return any(
        rule["kind"] == KIND_FILE and _covers(rule["path"], path) for rule in rule_set["rules"]
    )


def _judged_kind(st: os.stat_result) -> str:
    """What a descriptor is, when it is judged by its path: a file, a folder
    or a device (other than /dev/null and terminals, sorted out before)."""
    if stat.S_ISREG(st.st_mode):
        return "file"
    if stat.S_ISDIR(st.st_mode):
        return "folder"
    if stat.S_ISCHR(st.st_mode) or stat.S_ISBLK(st.st_mode):
        return "device"
    return ""


#: A deleted temporary file at most this big, in a temporary folder, is
#: most likely a shell here-string or here-document.
_HERE_DOC_MAX = 1 << 20


def _here_doc(shown: str, st: os.stat_result) -> bool:
    """True when a deleted file is most likely a shell here-string
    (``<<<``) or here-document (``<<``): small, and in /tmp or the
    shell's temporary folder ($TMPDIR)."""
    if not stat.S_ISREG(st.st_mode) or st.st_size > _HERE_DOC_MAX:
        return False
    name = shown[: -len(" (deleted)")] if shown.endswith(" (deleted)") else shown
    folders = {"/tmp", "/var/tmp"}
    if os.environ.get("TMPDIR"):
        folders.add(os.path.normpath(os.environ["TMPDIR"]))
    return os.path.dirname(name) in folders


def _file_path_of(fd: int, st: os.stat_result) -> Tuple[Optional[str], str]:
    """The one path an open file, folder or device can be judged by, or None
    and why not."""
    try:
        path = os.readlink("/proc/self/fd/%d" % fd)
    except OSError:
        path = ""
    if st.st_nlink == 0:
        why = "was deleted, so it has no path to judge"
        if _here_doc(path, st):
            why += (
                ". It looks like a shell here-string or here-document (<<< or <<). "
                "If it carries nothing private, say what it carries with "
                "--breaker-start, for example --breaker-start untrusted_input"
            )
        return None, why
    if st.st_nlink > 1 and not stat.S_ISDIR(st.st_mode):
        return None, "has a second name (a hard link), so its labels can't be told"
    if not path:
        return None, "has no path this process can read"
    if not path.startswith("/"):
        return None, "lies outside this view of the files"
    try:
        now = os.lstat(path)
    except OSError:
        return None, "lies outside this view of the files (%r is not there)" % path
    if (now.st_dev, now.st_ino) != (st.st_dev, st.st_ino):
        return None, "is not what %r now leads to" % path
    return path, ""


def stdio_labels(rule_sets: Sequence[Dict[str, Any]], fds: Sequence[int] = (0, 1, 2)) -> List[str]:
    """The breaker labels the launcher's standard streams give the agent,
    all together (see :func:`stdio_streams`)."""
    out: set = set()
    for entry in stdio_streams(rule_sets, fds):
        out.update(entry["labels"])
    return sorted(out)


def describe_streams(streams: Sequence[Dict[str, Any]]) -> str:
    """The streams and their labels, in words, for the start line."""
    return "; ".join(
        "%s is %s (%s)"
        % (e["name"], e["what"], ", ".join(e["labels"]) if e["labels"] else "nothing")
        for e in streams
    )


def find_helper(explicit: Optional[str] = None) -> Optional[List[str]]:
    """Return the helper command: ``explicit``, then ``$VOUCH_EBPF_HELPER``,
    then ``vouch-ebpf`` on ``PATH``. None when there is none."""
    for candidate in (explicit, os.environ.get(HELPER_ENV)):
        if candidate:
            return shlex.split(candidate)
    found = shutil.which("vouch-ebpf")
    return [found] if found else None


def _cgroup2_mounts() -> List[str]:
    """Where the cgroup v2 file system is mounted, as this process sees it."""
    mounts: List[str] = []
    try:
        with open("/proc/self/mountinfo", "r", encoding="utf-8") as handle:
            for line in handle:
                fields = line.split()
                if "-" not in fields:
                    continue
                dash = fields.index("-")
                if len(fields) > dash + 1 and fields[dash + 1] == "cgroup2" and len(fields) > 4:
                    mounts.append(fields[4].replace("\\040", " "))
    except OSError:
        pass
    return mounts or ["/sys/fs/cgroup"]


def _kill_in_cgroup(pid: int, cgroup: str, mounts: Optional[Sequence[str]] = None) -> None:
    """End process ``pid`` if, through a handle that pins it, it is still in
    ``cgroup`` (that exact cgroup, compared as a whole path)."""
    try:
        pidfd = os.pidfd_open(pid)  # type: ignore[attr-defined]
    except OSError:
        return
    try:
        with open("/proc/%d/cgroup" % pid, "r", encoding="utf-8") as handle:
            lines = handle.read().splitlines()
        want = os.path.normpath(cgroup)
        inside = any(
            line.startswith("0::")
            and line[3:] not in ("", "/")
            and any(
                os.path.normpath(mount + "/" + line[3:].lstrip("/")) == want
                for mount in (mounts if mounts is not None else _cgroup2_mounts())
            )
            for line in lines
        )
        if inside:
            signal.pidfd_send_signal(pidfd, signal.SIGKILL)  # type: ignore[attr-defined]
    except OSError:
        pass
    finally:
        os.close(pidfd)


@dataclass
class KernelSession:
    """One helper process keeping one agent's tree under its rules."""

    status: str
    reason: str = ""
    ready: Dict[str, Any] = field(default_factory=dict)
    done: Dict[str, Any] = field(default_factory=dict)
    _proc: Optional["subprocess.Popen[bytes]"] = None
    _replies: "queue.Queue[Optional[Dict[str, Any]]]" = field(default_factory=queue.Queue)
    _reader: Optional[threading.Thread] = None
    _audit: Optional[IO[str]] = None
    _errors: Optional[IO[bytes]] = None
    _agent_pid: Optional[int] = None
    _finishing: bool = False
    _lost: bool = False
    _lost_reason: str = ""
    _unconfirmed: bool = False
    _audit_error: Optional[str] = None
    _first_trip: Optional[Dict[str, Any]] = None
    #: What each standard stream gave the breaker's start, when the
    #: launcher worked it out (see :func:`stdio_streams`).
    streams: List[Dict[str, Any]] = field(default_factory=list)
    _lock: threading.Lock = field(default_factory=threading.Lock)

    @property
    def enforced(self) -> bool:
        return self.status == "ready"

    @property
    def lost(self) -> bool:
        """True when the helper stopped, or could no longer be read, while
        the agent was running."""
        return self._lost

    @property
    def lost_reason(self) -> str:
        """Why enforcement ended early, when :attr:`lost` is True."""
        return self._lost_reason

    @property
    def unconfirmed(self) -> bool:
        """True when the helper ended without confirming that it ended the
        agent's tree."""
        return self._unconfirmed

    @property
    def first_trip(self) -> Optional[Dict[str, Any]]:
        """The breaker part (``before``, ``refused``) of the first operation
        the two-of-three breaker refused, or None."""
        return self._first_trip

    @property
    def audit_error(self) -> Optional[str]:
        """Why writing the audit file failed, or None while it is complete."""
        return self._audit_error

    @classmethod
    def start(
        cls,
        plan: KernelPlan,
        helper: Optional[Sequence[str]],
        *,
        audit: Optional[IO[str]] = None,
        env: Optional[Dict[str, str]] = None,
    ) -> "KernelSession":
        """Start the helper and load the rules.

        Returns a session whose ``status`` is ``"ready"`` (enforced) or
        ``"off"`` (this machine cannot enforce; ``reason`` says why).

        Raises:
            KernelRefusedError: The helper refused the grants or digests.
        """
        start: Optional[List[str]] = None
        streams: List[Dict[str, Any]] = []
        if plan.breaker:
            start = plan.breaker_start
            if start is None:
                streams = stdio_streams(plan.rule_sets)
                start = sorted({label for e in streams for label in e["labels"]})
            if len(start) == len(LABELS):
                raise KernelRefusedError(
                    "the agent's standard streams already give it all three of private "
                    "data, untrusted content and a way out (%s)%s; pass --breaker-start to "
                    "say what they carry"
                    % (", ".join(start), ": " + describe_streams(streams) if streams else "")
                )
        if not helper:
            return cls(status="off", reason="the vouch-ebpf helper is not installed")
        errors = tempfile.TemporaryFile()
        try:
            # A session of its own: a terminal's Ctrl-C or hang-up reaches
            # the launcher, which ends the agent first, never the helper.
            proc = subprocess.Popen(
                list(helper) + ["serve", "--events"],
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                stderr=errors,
                env=env,
                close_fds=True,
                start_new_session=True,
            )
        except OSError as exc:
            errors.close()
            return cls(status="off", reason="the vouch-ebpf helper could not start: %s" % exc)
        session = cls(status="starting", _proc=proc, _audit=audit, _errors=errors, streams=streams)
        request: Dict[str, Any] = {
            "launcher": os.getpid(),
            "grants": plan.grants,
            "digests": plan.digests,
        }
        if start is not None:
            request["breakerStart"] = start
        try:
            session._send(request)
        except OSError:
            pass
        reply = session._first_reply()
        if reply is None:
            session._stop()
            detail = session._stderr()
            return cls(
                status="off",
                reason="the vouch-ebpf helper stopped before it was ready"
                + (": " + detail if detail else ""),
            )
        status = reply.get("status")
        if status == "ready":
            session.status = "ready"
            session.ready = reply
            return session
        session._stop()
        reason = str(reply.get("reason") or "no reason given")
        if status == "refused":
            raise KernelRefusedError(reason)
        return cls(status="off", reason=reason)

    def _first_reply(self) -> Optional[Dict[str, Any]]:
        """Read the helper's status line. The thread that reads it has ended
        by the time this returns, so the launcher forks the agent from a
        process with one thread."""
        assert self._proc is not None and self._proc.stdout is not None
        stdout = self._proc.stdout
        lines: List[bytes] = []
        reader = threading.Thread(target=lambda: lines.append(stdout.readline()), daemon=True)
        reader.start()
        reader.join(_START_TIMEOUT)
        if reader.is_alive():
            self._proc.kill()
            reader.join()
            return None
        try:
            message = json.loads(lines[0].decode("utf-8")) if lines and lines[0] else None
        except ValueError:
            return None
        return message if isinstance(message, dict) else None

    def _ensure_reader(self) -> None:
        if self._reader is None and self._proc is not None:
            self._reader = threading.Thread(target=self._read, daemon=True)
            self._reader.start()

    def _send(self, message: Dict[str, Any]) -> None:
        assert self._proc is not None and self._proc.stdin is not None
        self._proc.stdin.write(json.dumps(message).encode("utf-8") + b"\n")
        self._proc.stdin.flush()

    def _read(self) -> None:
        """Read the helper's output until it ends. However this ends, an
        agent still running is stopped unless the launcher is finishing."""
        assert self._proc is not None and self._proc.stdout is not None
        reason = "the vouch-ebpf helper stopped while the agent was running"
        try:
            for raw in self._proc.stdout:
                try:
                    message = json.loads(raw.decode("utf-8"))
                except ValueError:
                    continue
                if not isinstance(message, dict):
                    continue
                if "event" in message:
                    event = message["event"]
                    change = event.get("breaker") if isinstance(event, dict) else None
                    if (
                        self._first_trip is None
                        and isinstance(change, dict)
                        and change.get("refused")
                    ):
                        self._first_trip = change
                    self._write_audit(event)
                    continue
                self._replies.put(message)
        except Exception as exc:  # any failure here ends enforcement, below
            reason = "the launcher could not go on reading the vouch-ebpf helper (%s: %s)" % (
                type(exc).__name__,
                exc,
            )
        finally:
            with self._lock:
                if not self._finishing and self._agent_pid is not None:
                    # The helper is gone (the kernel has dropped its
                    # programs), or it can no longer be watched: nothing
                    # shows the grant is enforced now, so the agent stops.
                    self._lost = True
                    self._lost_reason = reason
                    self._stop_agent(self._agent_pid)
            self._replies.put(None)

    def _write_audit(self, event: Any) -> None:
        """Write one decision to the audit file. A failure (a full disk, say)
        is recorded and later decisions are not written, but the helper's
        output is still read, so losing the helper still stops the agent."""
        if self._audit is None or self._audit_error is not None:
            return
        try:
            self._audit.write(json.dumps(event, sort_keys=True) + "\n")
            self._audit.flush()
        except (OSError, ValueError) as exc:
            self._audit_error = str(exc) or type(exc).__name__

    def agent_ended(self) -> None:
        """Called by the launcher once the agent has exited, before it is
        reaped, so its process id is never signalled after it could be
        reused."""
        with self._lock:
            self._agent_pid = None

    def _leaf_cgroup(self) -> Optional[str]:
        groups = self.ready.get("groups") or []
        if groups and isinstance(groups[-1], dict):
            path = groups[-1].get("cgroup")
            if isinstance(path, str) and path:
                return path
        return None

    def _kill_file(self) -> Optional[str]:
        """The root group's ``cgroup.kill``, when the helper handed it over
        (Linux 5.14 and newer). It must sit in the root group the helper
        reported."""
        path = self.ready.get("killFile")
        groups = self.ready.get("groups") or []
        if not isinstance(path, str) or not groups or not isinstance(groups[0], dict):
            return None
        root = groups[0].get("cgroup")
        if not isinstance(root, str) or not root:
            return None
        if os.path.normpath(path) != os.path.join(os.path.normpath(root), "cgroup.kill"):
            return None
        return path

    def _kill_tree(self) -> bool:
        """End the agent's whole tree at once through the root group's
        ``cgroup.kill``. The kernel ends every process in the group and the
        groups beneath it, and any process being forked meanwhile, so no
        process can slip away by forking. False when there is no such file
        or it cannot be written."""
        path = self._kill_file()
        if path is None:
            return False
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0))
        except OSError:
            return False
        try:
            os.write(fd, b"1")
        except OSError:
            return False
        finally:
            os.close(fd)
        return True

    def _tree_emptied(self) -> bool:
        """Wait, briefly, until the root group's ``cgroup.events`` says no
        process is left, so nothing runs after the tree is reported ended
        (a killed process can still be finishing a write). False when the
        file cannot be read or the tree is still busy after the wait."""
        path = self._kill_file()
        if path is None:
            return False
        events = os.path.join(os.path.dirname(path), "cgroup.events")
        deadline = time.monotonic() + _KILL_WAIT
        while True:
            try:
                with open(events, "r", encoding="ascii") as handle:
                    lines = handle.read().splitlines()
            except (OSError, ValueError):
                return False
            if "populated 0" in lines:
                return True
            if time.monotonic() >= deadline:
                return False
            time.sleep(_KILL_POLL)

    def _stop_agent(self, pid: int) -> None:
        """End every process of the agent's tree, as the launcher can.

        The agent is not yet reaped, so its process id is still its own. Its
        process group goes with it. Then the whole tree is ended at once
        through the root group's ``cgroup.kill``, which the helper handed
        to the launcher. On a kernel without it, the cgroup's process list
        names the rest; each of those is checked to still be in the cgroup
        through a process handle before it is ended.
        """
        for target in (-pid, pid):
            try:
                os.kill(target, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                continue
        self._end_cgroup_members()

    def _end_cgroup_members(self) -> None:
        """End every process still in the agent's tree: all at once through
        ``cgroup.kill`` where the launcher holds it, otherwise one by one,
        each checked to be in the cgroup through a process handle first."""
        if self._kill_tree() and self._tree_emptied():
            return
        leaf = self._leaf_cgroup()
        if leaf is None or not hasattr(os, "pidfd_open"):
            return
        mounts = _cgroup2_mounts()
        for _ in range(100):
            try:
                with open(os.path.join(leaf, "cgroup.procs"), "r", encoding="ascii") as handle:
                    members = [int(x) for x in handle.read().split()]
            except (OSError, ValueError):
                return
            if not members:
                return
            for member in members:
                _kill_in_cgroup(member, leaf, mounts)

    def _next(self, timeout: float) -> Optional[Dict[str, Any]]:
        try:
            return self._replies.get(timeout=timeout)
        except queue.Empty:
            return None

    def _stderr(self) -> str:
        if self._errors is None:
            return ""
        try:
            self._errors.seek(0)
            return self._errors.read().decode("utf-8", "replace").strip()[-500:]
        except (OSError, ValueError):
            return ""

    def _stop(self) -> None:
        if self._proc is None:
            return
        try:
            if self._proc.stdin is not None:
                self._proc.stdin.close()
        except OSError:
            pass
        try:
            self._proc.wait(timeout=_END_TIMEOUT)
        except subprocess.TimeoutExpired:
            self._proc.kill()
            self._proc.wait()
        if self._reader is not None:
            self._reader.join(timeout=5)
        elif self._proc.stdout is not None:
            self._proc.stdout.close()
        if self._errors is not None and self.status == "ready":
            self._errors.close()
            self._errors = None

    def place(self, pid: int) -> None:
        """Move the agent process into its cgroup before it runs.

        Raises:
            OSError: The helper could not place it.
        """
        if not self.enforced:
            return
        with self._lock:
            self._agent_pid = pid
        self._ensure_reader()
        self._send({"place": pid})
        reply = self._next(_PLACE_TIMEOUT)
        if reply is None or reply.get("placed") != pid:
            reason = (reply or {}).get("reason") or "no answer from the vouch-ebpf helper"
            raise OSError("could not place the agent under kernel enforcement: %s" % reason)

    def finish(self) -> Dict[str, Any]:
        """End the tree, collect the last decisions, and stop the helper."""
        if self._proc is None:
            return {}
        with self._lock:
            self._finishing = True
        self._ensure_reader()
        try:
            if self._proc.stdin is not None:
                self._proc.stdin.close()
        except OSError:
            pass
        reply = self._next(_END_TIMEOUT)
        while reply is not None and reply.get("status") != "done":
            reply = self._next(_END_TIMEOUT)
        self._stop()
        self._proc = None
        if reply is None and self.enforced and not self._lost:
            # The helper did not say it ended the tree: what is left of it
            # may be running without rules. End it here, and do not count
            # the run as enforced.
            self._unconfirmed = True
            self._end_cgroup_members()
        self.done = reply or {}
        return self.done

    def report(self) -> Dict[str, Any]:
        """The kernel part of the run report."""
        out = self._report()
        if self._audit is not None:
            out["auditComplete"] = self._audit_error is None
            if self._audit_error is not None:
                out["auditError"] = self._audit_error
        return out

    def _report(self) -> Dict[str, Any]:
        if not self.enforced:
            return {"enforced": False, "reason": self.reason}
        if self._lost:
            return {
                "enforced": False,
                "endedEarly": True,
                "reason": self._lost_reason + ", so the agent was stopped",
                "groups": self.ready.get("groups"),
                "profile": self.ready.get("profile"),
            }
        if self._unconfirmed:
            return {
                "enforced": False,
                "reason": "the vouch-ebpf helper did not confirm that it ended the agent's "
                "tree, so the run is not shown as enforced to the end",
                "groups": self.ready.get("groups"),
                "profile": self.ready.get("profile"),
            }
        out: Dict[str, Any] = {
            "enforced": True,
            "mechanism": "ebpf",
            "files": self.ready.get("files"),
            "network": self.ready.get("network"),
            "groups": self.ready.get("groups"),
            "profile": self.ready.get("profile"),
        }
        if self.ready.get("files") != "on":
            out["filesReason"] = self.ready.get("filesReason")
        if self.ready.get("limits") is not None:
            out["limits"] = self.ready["limits"]
        if self.done.get("stats") is not None:
            out["stats"] = self.done["stats"]
        if self.ready.get("breaker") == "on":
            # Without the helper's last word, the start is all that is
            # known: the state and the trips are not.
            out["breaker"] = self.done.get("breaker") or {
                "state": None,
                "start": self.ready.get("breakerStart"),
                "trips": None,
            }
        return out
