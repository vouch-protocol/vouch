"""
`vouch onboard --quick`, end to end, through the installed ``vouch`` command.

In a brand-new home folder: run the wizard, start the sidecar with the exact
command it prints, ask that sidecar for a credential through the generated
tool wrapper, and send it to the generated verifier. The verifier answers 200.
With ``--post-quantum`` the sidecar signs with both proofs (signing.hybrid in
the vouch-policy.json the wizard writes) and the
generated verifier checks both; a credential stripped down to its Ed25519
proof is then refused.
"""

from __future__ import annotations

import json
import os
import shlex
import shutil
import site
import socket
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Dict, List, Optional

import pytest

REPO = Path(__file__).resolve().parent.parent

INTENT = {
    "action": "http.post",
    "target": "partner-api",
    "resource": "https://api.partner.example/orders",
}


def _console_entry() -> List[str]:
    """The ``vouch`` command of this Python: the script installed beside it,
    else ``python -m vouch.cli``. Never another ``vouch`` that happens to be
    first on PATH, which may run another Python."""
    here = Path(sys.executable).parent
    for name in ("vouch", "vouch.exe"):
        candidate = here / name
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return [str(candidate)]
    return [sys.executable, "-m", "vouch.cli"]


@pytest.fixture(scope="module")
def vouch_command() -> List[str]:
    return _console_entry()


def _env(home: Path) -> Dict[str, str]:
    env = {
        k: v for k, v in os.environ.items() if not (k.startswith("VOUCH_") and k != "VOUCH_VAULT")
    }
    # `vouch sidecar` runs the Go binary; keep the path to it when one is set.
    if os.environ.get("VOUCH_SIDECAR_BIN"):
        env["VOUCH_SIDECAR_BIN"] = os.environ["VOUCH_SIDECAR_BIN"]
    else:
        # The released sidecar it downloads may predate the OS vault, so the
        # identity is locked with a passphrase it reads. With a sidecar built
        # here, the lock goes to the test's stand-in vault.
        env["VOUCH_VAULT"] = "none"
        env["VOUCH_KEY_PASSPHRASE"] = "onboard test passphrase"
    env["HOME"] = str(home)
    env["USERPROFILE"] = str(home)
    env["PYTHONPATH"] = os.pathsep.join(
        [str(REPO)] + ([os.environ["PYTHONPATH"]] if os.environ.get("PYTHONPATH") else [])
    )
    env.setdefault("PYTHONUSERBASE", site.getuserbase())
    return env


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _printed_sidecar_command(output: str) -> List[str]:
    for line in output.splitlines():
        line = line.strip()
        if line.startswith("vouch sidecar "):
            return shlex.split(line)
    raise AssertionError(f"the wizard printed no sidecar command:\n{output}")


def _wait_for_health(url: str, process: subprocess.Popen, seconds: float = 30.0) -> None:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if process.poll() is not None:
            out = process.stdout.read() if process.stdout else ""
            raise AssertionError(f"the sidecar stopped (exit {process.returncode}):\n{out}")
        try:
            with urllib.request.urlopen(url, timeout=1) as response:
                if response.status == 200:
                    return
        except (urllib.error.URLError, OSError):
            pass
        time.sleep(0.2)
    process.terminate()
    out = process.communicate(timeout=10)[0]
    raise AssertionError(f"the sidecar did not answer /health in time:\n{out}")


def _load(path: Path, name: str) -> dict:
    namespace = {"__name__": name}
    exec(compile(path.read_text(), str(path), "exec"), namespace)
    return namespace


@pytest.mark.parametrize("post_quantum", [False, True], ids=["ed25519", "post-quantum"])
def test_onboard_quick_sidecar_toolwire_and_verifier_agree(tmp_path, vouch_command, post_quantum):
    pytest.importorskip("fastapi")
    pytest.importorskip("httpx")
    from fastapi.testclient import TestClient

    if post_quantum:
        pytest.importorskip("pqcrypto")

    home = tmp_path / "home"
    home.mkdir()
    out = tmp_path / "project"
    out.mkdir()
    env = _env(home)

    argv = [*vouch_command, "onboard", "--quick", "--out-dir", str(out)]
    if post_quantum:
        argv.append("--post-quantum")
    wizard = subprocess.run(
        argv,
        cwd=out,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
        stdin=subprocess.DEVNULL,
    )
    assert wizard.returncode == 0, wizard.stdout + wizard.stderr

    command = _printed_sidecar_command(wizard.stdout)
    assert "--policy" in command
    policy = json.loads((out / "vouch-policy.json").read_text())
    assert policy.get("signing", {}).get("hybrid", False) is post_quantum
    did_doc = json.loads((out / "did.json").read_text())
    methods = [m["id"].rsplit("#", 1)[1] for m in did_doc["verificationMethod"]]
    assert methods == (["key-1", "key-2"] if post_quantum else ["key-1"])

    # The printed command, as printed, on a free port.
    port = _free_port()
    sidecar = subprocess.Popen(
        vouch_command + command[1:] + ["--port", str(port)],
        cwd=out,
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        _wait_for_health(f"http://127.0.0.1:{port}/health", sidecar)

        toolwire = _load(out / "vouch-toolwire.py", "vouch_toolwire")
        toolwire["SIDECAR_URL"] = f"http://127.0.0.1:{port}/sign"
        headers = toolwire["vouch_headers"](**INTENT)
        credential = json.loads(headers["Vouch-Credential"])
        proofs = (
            credential["proof"] if isinstance(credential["proof"], list) else [credential["proof"]]
        )
        assert len(proofs) == (2 if post_quantum else 1)

        verifier = _load(out / "vouch-verifier.py", "vouch_verifier")
        api = TestClient(verifier["app"])
        response = api.post("/example", headers=headers)
        assert response.status_code == 200, response.text
        assert response.json() == {"agent": credential["issuer"], "action": "http.post"}

        if post_quantum:
            # The same issuer with its Ed25519 proof alone: the verifier wants both.
            fresh = json.loads(toolwire["vouch_headers"](**INTENT)["Vouch-Credential"])
            fresh["proof"] = [p for p in fresh["proof"] if p["cryptosuite"] == "eddsa-jcs-2022"][0]
            downgraded = {"Vouch-Credential": json.dumps(fresh, separators=(",", ":"))}
            refused = api.post("/example", headers=downgraded)
            assert refused.status_code == 401, refused.text
    finally:
        sidecar.terminate()
        try:
            sidecar.wait(timeout=10)
        except subprocess.TimeoutExpired:
            sidecar.kill()
            sidecar.wait(timeout=10)
        if sidecar.stdout:
            sidecar.stdout.close()
