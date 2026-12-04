"""
``vouch sidecar``: find the Go sidecar binary and run it.

The signing sidecar is the Go program ``vouch-sidecar``. This command looks
for it and runs it with exactly the flags it was given, so
``vouch sidecar --did did:web:agent.example.com --policy vouch-policy.json`` and
``vouch-sidecar --did did:web:agent.example.com --policy vouch-policy.json`` do the
same thing. Run ``vouch sidecar --help`` for the flags.

Where it looks, in order:

1. ``VOUCH_SIDECAR_BIN``, the path to the binary;
2. ``vouch-sidecar`` on the ``PATH``;
3. where ``go install`` puts it: ``$GOBIN``, ``$GOPATH/bin``, ``~/go/bin``.

There is no download: when no binary is found the command says how to get one
and exits with status 127.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from typing import List, Mapping, Optional

BINARY_ENV = "VOUCH_SIDECAR_BIN"
BINARY_NAME = "vouch-sidecar"
NOT_FOUND_STATUS = 127

INSTALL_HELP = (
    "vouch sidecar runs the Go sidecar binary (vouch-sidecar), and none was found.\n"
    "Get it one of these ways:\n"
    "  go install github.com/vouch-protocol/vouch/go-sidecar/cmd/vouch-sidecar@latest\n"
    "  docker run ghcr.io/vouch-protocol/sidecar:latest   (the container image)\n"
    f"Or set {BINARY_ENV} to the path of a vouch-sidecar binary you already have."
)


class BinaryNotFound(RuntimeError):
    """No Go sidecar binary was found."""


def _executable(path: str) -> bool:
    return os.path.isfile(path) and os.access(path, os.X_OK)


def find_binary(environ: Optional[Mapping[str, str]] = None) -> str:
    """The path of the Go sidecar binary.

    Raises:
      BinaryNotFound: there is none, or ``VOUCH_SIDECAR_BIN`` names a file
        that is not an executable program.
    """
    env = os.environ if environ is None else environ
    named = env.get(BINARY_ENV, "")
    if named:
        if not _executable(named):
            raise BinaryNotFound(f"{BINARY_ENV} is {named!r}, which is not an executable file")
        return named
    exe = BINARY_NAME + (".exe" if sys.platform == "win32" else "")
    on_path = shutil.which(exe, path=env.get("PATH"))
    if on_path:
        return on_path
    folders = []
    if env.get("GOBIN"):
        folders.append(env["GOBIN"])
    for gopath in (env.get("GOPATH") or "").split(os.pathsep):
        if gopath:
            folders.append(os.path.join(gopath, "bin"))
    home = env.get("HOME") or os.path.expanduser("~")
    folders.append(os.path.join(home, "go", "bin"))
    for folder in folders:
        candidate = os.path.join(folder, exe)
        if _executable(candidate):
            return candidate
    raise BinaryNotFound(INSTALL_HELP)


def main(argv: Optional[List[str]] = None) -> int:
    """Run the Go sidecar with ``argv``; returns its exit status, or 127 when
    there is no binary to run."""
    args = list(sys.argv[1:] if argv is None else argv)
    try:
        binary = find_binary()
    except BinaryNotFound as e:
        print(f"vouch sidecar: {e}", file=sys.stderr)
        return NOT_FOUND_STATUS
    if os.name == "posix":
        # Become the sidecar, so signals and the exit status are its own.
        sys.stdout.flush()
        sys.stderr.flush()
        os.execv(binary, [binary] + args)
    try:
        return subprocess.call([binary] + args)
    except KeyboardInterrupt:
        return 130
