"""Run the Go sidecar binary from a test.

The sidecar is the Go ``vouch-sidecar`` binary; ``vouch sidecar`` only finds
and runs it. Tests that need a running sidecar use :func:`running`, which
skips the test when no binary can be found (set ``VOUCH_SIDECAR_BIN``, or put
``vouch-sidecar`` on the PATH). Tests never download one.

The sidecar needs a policy file. Unless a test passes ``--policy`` or sets
``VOUCH_POLICY``, :func:`running` and :func:`start_failure` write one into the
home folder: ``signing.allowAnyAction`` (sign any action) plus whatever the
test passes as ``policy`` (for example ``{"signing": {"hybrid": True}}``).
"""

from __future__ import annotations

import contextlib
import copy
import json
import os
import socket
import subprocess
import time
import urllib.error
import urllib.request
from typing import Any, Dict, Iterator, List, Optional

import pytest

from vouch.servers.sidecar import BinaryNotFound, find_binary


def binary() -> Optional[str]:
    try:
        return find_binary()
    except BinaryNotFound:
        return None


def require_binary() -> str:
    found = binary()
    if found is None:
        pytest.skip("no Go sidecar binary (set VOUCH_SIDECAR_BIN or put vouch-sidecar on the PATH)")
    return found


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def home_with_keystore(home: str, keystore: str) -> str:
    """Make ``home``/.vouch/keys lead to ``keystore``, where the Go sidecar
    looks for saved identities."""
    os.makedirs(os.path.join(home, ".vouch"), exist_ok=True)
    link = os.path.join(home, ".vouch", "keys")
    if not os.path.lexists(link):
        os.symlink(keystore, link)
    return home


def write_policy(home: str, policy: Optional[Dict[str, Any]] = None) -> str:
    """Write a policy file for the sidecar into ``home``; returns its path.

    ``policy`` is merged over ``{"version": 1}``; without ``rules`` the
    sidecar is told to sign any action (``signing.allowAnyAction``)."""
    document: Dict[str, Any] = {"version": 1}
    document.update(copy.deepcopy(policy or {}))
    if "rules" not in document:
        signing = document.setdefault("signing", {})
        signing.setdefault("allowAnyAction", True)
    os.makedirs(home, exist_ok=True)
    path = os.path.join(home, "vouch-policy.json")
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(document, handle)
    os.chmod(path, 0o600)
    return path


def _child_env(
    flags: List[str], home: str, env: Optional[Dict[str, str]], policy: Optional[Dict[str, Any]]
) -> Dict[str, str]:
    child_env = {"PATH": os.environ.get("PATH", ""), "HOME": home}
    child_env.update(env or {})
    if "--policy" not in flags and "VOUCH_POLICY" not in child_env:
        child_env["VOUCH_POLICY"] = write_policy(home, policy)
    return child_env


@contextlib.contextmanager
def running(
    flags: List[str],
    home: str,
    env: Optional[Dict[str, str]] = None,
    policy: Optional[Dict[str, Any]] = None,
) -> Iterator[str]:
    """Start the Go sidecar with ``flags`` and ``home`` as its home folder;
    yields its URL. ``policy`` goes into the policy file it reads."""
    exe = require_binary()
    port = free_port()
    child_env = _child_env(flags, home, env, policy)
    process = subprocess.Popen(
        [exe, *flags, "--port", str(port)],
        env=child_env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    url = f"http://127.0.0.1:{port}"
    try:
        deadline = time.monotonic() + 15
        while True:
            if process.poll() is not None:
                out = process.stdout.read() if process.stdout else ""
                raise AssertionError(f"the sidecar stopped (exit {process.returncode}):\n{out}")
            try:
                urllib.request.urlopen(url + "/health", timeout=1).read()
                break
            except (urllib.error.URLError, OSError):
                if time.monotonic() > deadline:
                    raise AssertionError("the sidecar did not answer /health in time") from None
                time.sleep(0.05)
        yield url
    finally:
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=10)
        if process.stdout:
            process.stdout.close()


def post(url: str, path: str, body: Dict[str, Any], token: str = "") -> "tuple[int, Any]":
    """POST JSON; returns (status, parsed answer or the refusal text)."""
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(
        url + path, data=json.dumps(body).encode(), headers=headers, method="POST"
    )
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            return response.status, json.loads(response.read())
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode().strip()


def start_failure(
    flags: List[str],
    home: str,
    env: Optional[Dict[str, str]] = None,
    policy: Optional[Dict[str, Any]] = None,
) -> str:
    """Run the Go sidecar expecting it to refuse to start; returns what it
    printed."""
    exe = require_binary()
    child_env = _child_env(flags, home, env, policy)
    result = subprocess.run(
        [exe, *flags, "--port", str(free_port())],
        env=child_env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert result.returncode != 0, f"the sidecar started: {result.stdout}"
    return result.stdout + result.stderr


def get(url: str, path: str) -> Any:
    with urllib.request.urlopen(url + path, timeout=10) as response:
        return json.loads(response.read())
