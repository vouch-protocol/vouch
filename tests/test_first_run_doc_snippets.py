"""
Doc snippets from the first-run path, run exactly as written.

The Help page and the knowledge base show these Python examples. Each one is
read out of the page, run in its own process with a temporary home folder,
and has to print what the page says it prints:

- checking a did:web delegation chain with nothing hosted (`key_resolver=`
  with the key of every DID in the chain, the signer included);
- revoking offline: a lost device (`DeviceRegistry`) and one credential (a
  status list handed over with `status_fetch=`).
"""

from __future__ import annotations

import json
import os
import shlex
import subprocess
import sys
from pathlib import Path
from typing import List

import pytest

REPO = Path(__file__).resolve().parent.parent
HELP = REPO / "website" / "src" / "app" / "help" / "help-data.ts"
KNOWLEDGE = {
    "delegation": [
        REPO / "claude-skill" / "skills" / "vouch-protocol" / "reference" / "delegation.md",
        REPO / "website-agent" / "backend" / "knowledge" / "delegation.md",
        REPO / "openai-gpt" / "knowledge" / "vouch-knowledge.md",
        REPO / "gemini-gem" / "knowledge" / "vouch-knowledge.md",
    ],
    "revocation": [
        REPO / "claude-skill" / "skills" / "vouch-protocol" / "reference" / "revocation.md",
        REPO / "website-agent" / "backend" / "knowledge" / "revocation.md",
        REPO / "openai-gpt" / "knowledge" / "vouch-knowledge.md",
        REPO / "gemini-gem" / "knowledge" / "vouch-knowledge.md",
    ],
}

KEY_RESOLVER = "# Three did:web identities, checked here with nothing hosted."
DEVICES = "root = AgentIdentity(persist=False)     # your root identity (a did:key)"
STATUS_LIST = "issuer = Signer.from_keypair(generate_identity())   # a did:key issuer"


def _help_text() -> str:
    """The Help page's markdown, with the template-literal escapes undone."""
    if not HELP.exists():
        pytest.skip("website sources are not part of this checkout")
    return HELP.read_text().replace("\\`", "`").replace("\\${", "${")


def _python_block(text: str, marker: str) -> str:
    """The ```python block that holds ``marker``."""
    at = text.index(marker)
    start = text.rindex("```python\n", 0, at) + len("```python\n")
    end = text.index("```", at)
    return text[start:end]


def _sources(topic: str) -> List[str]:
    texts = [_help_text()]
    for path in KNOWLEDGE[topic]:
        if not path.exists():
            pytest.skip(f"{path.name} is not part of this checkout")
        texts.append(path.read_text())
    return texts


def _run(code: str, tmp_path: Path) -> List[str]:
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    env = {
        k: v for k, v in os.environ.items() if not (k.startswith("VOUCH_") and k != "VOUCH_VAULT")
    }
    env.update(HOME=str(home), USERPROFILE=str(home), PYTHONPATH=str(REPO))
    script = tmp_path / "snippet.py"
    script.write_text(code)
    result = subprocess.run(
        [sys.executable, str(script)],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    return result.stdout.splitlines()


def test_every_copy_shows_the_same_snippets():
    for topic, markers in (
        ("delegation", [KEY_RESOLVER]),
        ("revocation", [DEVICES, STATUS_LIST]),
    ):
        for marker in markers:
            blocks = {_python_block(text, marker) for text in _sources(topic)}
            assert len(blocks) == 1, f"the copies of the {topic} snippet differ"


def test_key_resolver_with_every_did_in_the_chain_verifies(tmp_path):
    code = _python_block(_help_text(), KEY_RESOLVER)
    # The text around it says to list every DID, the signer included.
    assert "worker.did: worker.public_key_jwk" in code
    assert _run(code, tmp_path) == ["True"]


def test_key_resolver_without_the_signer_is_refused(tmp_path):
    code = _python_block(_help_text(), KEY_RESOLVER)
    without_signer = code.replace("    worker.did: worker.public_key_jwk,\n", "")
    assert without_signer != code
    assert _run(without_signer, tmp_path) == ["False"]


def test_a_revoked_device_is_refused_offline(tmp_path):
    out = _run(_python_block(_help_text(), DEVICES), tmp_path)
    assert out[0] == "True"
    assert out[1].startswith("False ") and "is revoked" in out[1]


def test_a_revoked_credential_is_refused_offline(tmp_path):
    assert _run(_python_block(_help_text(), STATUS_LIST), tmp_path) == ["True", "False revoked"]


# ---------------------------------------------------------------------------
# The developer reference (website/src/app/reference): its examples run too
# ---------------------------------------------------------------------------

REFERENCE_DATA = REPO / "website" / "src" / "app" / "reference" / "_data"


def _python_api_examples():
    """(name, code) for the Example: block of every name in vouch.__all__."""
    import inspect
    import re

    import vouch

    fence = re.compile(r"^\s*Examples?:\s*\n\s*```python\n(.*?)\n\s*```", re.S | re.M)
    out = []
    for name in vouch.__all__:
        obj = getattr(vouch, name, None)
        if not (inspect.isclass(obj) or inspect.isfunction(obj)):
            continue
        for i, m in enumerate(fence.finditer(inspect.getdoc(obj) or "")):
            lines = m.group(1).split("\n")
            indent = min((len(ln) - len(ln.lstrip()) for ln in lines if ln.strip()), default=0)
            out.append((f"{name}-{i}", "\n".join(ln[indent:] for ln in lines) + "\n"))
    return out


@pytest.mark.parametrize("name, code", _python_api_examples())
def test_every_python_api_example_runs(name, code, tmp_path):
    _run(code, tmp_path)


def test_every_policy_example_loads_and_every_wrong_value_gives_its_refusal():
    import json

    from vouch.exceptions import PolicyError
    from vouch.policy import Policy

    if not REFERENCE_DATA.exists():
        pytest.skip("website sources are not part of this checkout")
    data = json.loads((REFERENCE_DATA / "policy.json").read_text())
    for key in data["keys"]:
        if "snippet" in key:
            Policy.from_dict(key["snippet"], env={})  # raises if the example is wrong
    # The refusals were read from the loader; one per kind still comes back.
    with pytest.raises(PolicyError, match="must be a duration"):
        Policy.from_dict({"version": 1, "credential": {"maxLifetime": "10"}}, env={})


def test_every_runnable_cli_example_runs_in_order(tmp_path):
    from vouch.cli._examples import EXAMPLES

    home = tmp_path / "home"
    work = tmp_path / "work"
    shims = tmp_path / "bin"
    for folder in (home, work, shims):
        folder.mkdir()
    shim = shims / "vouch"
    shim.write_text(f'#!/bin/sh\nexec "{sys.executable}" -m vouch.cli "$@"\n')
    shim.chmod(0o755)
    env = {
        k: v for k, v in os.environ.items() if not (k.startswith("VOUCH_") and k != "VOUCH_VAULT")
    }
    env.update(
        HOME=str(home),
        USERPROFILE=str(home),
        PYTHONPATH=str(REPO),
        PATH=f"{shims}{os.pathsep}{env.get('PATH', '')}",
    )
    if sys.platform == "win32":
        pytest.skip("the examples are POSIX shell lines")
    ran = 0
    for examples in EXAMPLES.values():
        for example in examples:
            if not example.runs:
                continue
            result = subprocess.run(
                ["/bin/sh", "-c", example.command],
                cwd=work,
                env=env,
                capture_output=True,
                text=True,
                timeout=120,
                stdin=subprocess.DEVNULL,
            )
            # An earlier example wrote the key file key.json here. So the scan
            # examples find it, name it, and end with status 1.
            scans_a_key = example.command.startswith("vouch scan") and (work / "key.json").exists()
            said = f"{example.command}\n{result.stdout}{result.stderr}"
            assert result.returncode == (1 if scans_a_key else 0), said
            if scans_a_key:
                assert "key.json" in result.stdout
                for method in json.loads((work / "key.json").read_text())["verificationMethod"]:
                    assert method["secretKeyMultibase"][:12] not in said
            ran += 1
    assert ran >= 20
    assert (work / "key.json").exists()


def test_the_documented_delegate_example_works_end_to_end(tmp_path):
    """The grant from the `vouch delegate` example lets the delegatee act on
    reports/q3, and only on what sits under reports."""
    from vouch.cli._examples import EXAMPLES

    if sys.platform == "win32":
        pytest.skip("the examples are POSIX shell lines")
    example = EXAMPLES["delegate"][0]
    env = {
        k: v for k, v in os.environ.items() if not (k.startswith("VOUCH_") and k != "VOUCH_VAULT")
    }
    env["PYTHONPATH"] = str(REPO)

    def vouch(home, *args):
        run_env = dict(env, HOME=str(home), USERPROFILE=str(home))
        return subprocess.run(
            [sys.executable, "-m", "vouch.cli", *args],
            cwd=tmp_path,
            env=run_env,
            capture_output=True,
            text=True,
            timeout=120,
            stdin=subprocess.DEVNULL,
        )

    issuer, delegatee = tmp_path / "issuer", tmp_path / "delegatee"
    for home in (issuer, delegatee):
        home.mkdir()
        assert vouch(home, "init", "--yes").returncode == 0
    issuer_did = vouch(issuer, "whoami").stdout.strip()
    delegatee_did = vouch(delegatee, "whoami").stdout.strip()

    # The documented command line, with the delegatee's DID in place of the sample one.
    argv = shlex.split(example.command)
    assert argv[0] == "vouch"
    argv[argv.index("--to") + 1] = delegatee_did
    granted = vouch(issuer, *argv[1:])
    assert granted.returncode == 0, granted.stderr
    assert "reports/q3" in example.says

    intent = {"action": "read", "target": "svc", "resource": "reports/q3"}
    signed = vouch(delegatee, "sign", json.dumps(intent), "--json", "--parent", "grant.json")
    assert signed.returncode == 0, signed.stderr
    (tmp_path / "cred.json").write_text(signed.stdout)
    # A did:key names its Ed25519 key alone. The grant also carries an ML-DSA
    # proof, so the delegatee pins the issuer's ML-DSA key, given out of band.
    from vouch.keys import KeyManager

    issuer_keys = KeyManager(key_dir=str(issuer / ".vouch" / "keys"))
    pin = {"ed25519": issuer_did[len("did:key:") :]}
    pin["mldsa"] = issuer_keys.post_quantum_public_key(issuer_did)
    policy = {"version": 1, "trust": {"roots": [issuer_did], "keys": {issuer_did: pin}}}
    (tmp_path / "vouch-policy.json").write_text(json.dumps(policy))
    checked = vouch(delegatee, "verify", "cred.json", "--trust", issuer_did)
    assert checked.returncode == 0, checked.stdout + checked.stderr
    assert "VALID" in checked.stdout

    # Outside the grant, and a name that only shares the prefix, are refused.
    for resource in ("secrets/keys", "reportsX/q3", "reports/../secrets"):
        outside = dict(intent, resource=resource)
        refused = vouch(delegatee, "sign", json.dumps(outside), "--json", "--parent", "grant.json")
        assert refused.returncode != 0, resource
