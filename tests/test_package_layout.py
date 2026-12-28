"""The package layout rules (release 4.0).

- ``import vouch`` loads only ``vouch``, ``vouch._version`` and
  ``vouch.exceptions``, and no third-party module.
- ``vouch`` exports its 46 names, each loaded on first use.
- The core never imports ``vouch.profiles``, ``vouch.servers``,
  ``vouch.tools`` or ``vouch.integrations``; nothing outside ``vouch.profiles``
  and the command line imports a profile.
- A server or guard adapter whose extra is missing says which extra to install.
- The old module paths are gone (no shims).
"""

import ast
import importlib
import json
import os
import pathlib
import subprocess
import sys

import pytest

import vouch

ROOT = pathlib.Path(vouch.__file__).resolve().parent
LAYERS = ("vouch.profiles", "vouch.servers", "vouch.tools", "vouch.integrations", "vouch.cli")

TOP_LEVEL = {
    "__version__",
    "Agent", "AgentIdentity", "KeyPair", "generate_identity", "KeyStore", "open_keystore",
    "resolve_did",
    "Signer", "sign", "sign_intent", "signed", "sign_tools", "current_credential",
    "Verifier", "verify", "Passport", "CredentialPassport", "VerifyOutcome",
    "delegate", "grant_chain", "grant_digest",
    "StatusList", "build_status_list_credential", "verify_status", "RevocationRegistry",
    "Guard", "Call", "Decision", "Policy", "load_policy",
    "HeartbeatSession", "HeartbeatScheduler", "HeartbeatVitals", "Vitals", "HeartbeatRefused",
    "verify_live_pass", "evaluate_trust",
    "AuditTrail", "commit_outcome", "verify_commitment", "attest_outcome", "verify_attestation",
    "VouchError", "VerificationError", "PolicyError",
}  # fmt: skip

# The one place the core reaches into vouch.integrations: vouch.sign_tools
# hands a LangChain, CrewAI, OpenAI Agents or AutoGen tool object to that
# framework's adapter, only when it is given such an object.
ALLOWED_CORE_IMPORTS = {
    ("vouch.autosign", "vouch.integrations.autogen"),
    ("vouch.autosign", "vouch.integrations.crewai"),
    ("vouch.autosign", "vouch.integrations.langchain"),
    ("vouch.autosign", "vouch.integrations.openai"),
    # A warning about the grant file hides any key pasted into its path.
    ("vouch._operator_grant", "vouch.tools.scan"),
}


def _run(code: str) -> str:
    result = subprocess.run(
        [sys.executable, "-c", code],
        capture_output=True,
        text=True,
        env=dict(os.environ),
        timeout=60,
    )
    assert result.returncode == 0, result.stderr
    return result.stdout


_NEEDS_STDLIB_NAMES = pytest.mark.skipif(
    sys.version_info < (3, 10), reason="sys.stdlib_module_names is Python 3.10 and later"
)


@_NEEDS_STDLIB_NAMES
def test_import_vouch_loads_only_the_core_entry_point():
    out = _run(
        "import sys; before = set(sys.modules); import vouch; "
        "import json; print(json.dumps(sorted(set(sys.modules) - before)))"
    )
    loaded = json.loads(out)
    ours = sorted(m for m in loaded if m == "vouch" or m.startswith("vouch."))
    assert ours == ["vouch", "vouch._version", "vouch.exceptions"]
    third_party = [
        m
        for m in loaded
        if not (m == "vouch" or m.startswith("vouch."))
        and m.split(".")[0] not in sys.stdlib_module_names
    ]
    assert third_party == []


@_NEEDS_STDLIB_NAMES
def test_the_core_needs_only_cryptography_httpx_jwcrypto_and_pqcrypto():
    # The four required dependencies first (with whatever they load), then
    # every top-level name: nothing else from outside the standard library.
    out = _run(
        "import sys, contextlib\n"
        "import cryptography.hazmat.primitives.asymmetric.ed25519, httpx, jwcrypto.jwk\n"
        "with contextlib.suppress(ImportError):\n"
        "    import pqcrypto.sign.ml_dsa_44\n"
        "before = set(sys.modules)\n"
        "import vouch\n"
        "[getattr(vouch, n) for n in vouch.__all__]\n"
        "import json; print(json.dumps(sorted(set(sys.modules) - before)))"
    )
    loaded = json.loads(out)
    third_party = {
        m.split(".")[0]
        for m in loaded
        if not m.startswith("vouch") and m.split(".")[0] not in sys.stdlib_module_names
    }
    assert third_party <= {"cryptography", "httpx", "jwcrypto", "pqcrypto"}
    assert not any(m.startswith(LAYERS) for m in loaded)


def test_vouch_exports_its_46_names():
    assert set(vouch.__all__) == TOP_LEVEL
    assert len(vouch.__all__) == 46
    for name in vouch.__all__:
        assert getattr(vouch, name) is not None, name
    with pytest.raises(AttributeError):
        vouch.protect  # renamed sign_tools  # noqa: B018
    with pytest.raises(AttributeError):
        vouch.AsyncVerifier  # Verifier.averify  # noqa: B018


def _layer(module: str) -> str:
    for layer in LAYERS:
        if module == layer or module.startswith(layer + "."):
            return layer
    return "core"


def _imports():
    for path in sorted(ROOT.rglob("*.py")):
        if "pro" in path.relative_to(ROOT).parts[:1]:
            continue
        parts = path.relative_to(ROOT.parent).with_suffix("").parts
        module = ".".join(parts[:-1] if parts[-1] == "__init__" else parts)
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            if isinstance(node, ast.Import):
                targets = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
                targets = [node.module]
            else:
                continue
            for target in targets:
                if target.startswith("vouch."):
                    yield module, target


def test_the_core_never_imports_profiles_servers_tools_or_integrations():
    problems = []
    for module, target in _imports():
        if _layer(module) != "core" or _layer(target) == "core":
            continue
        if (module, ".".join(target.split(".")[:3])) not in ALLOWED_CORE_IMPORTS:
            problems.append(f"{module} imports {target}")
    assert problems == []


def test_only_profiles_and_the_command_line_import_a_profile():
    problems = []
    for module, target in _imports():
        if _layer(target) != "vouch.profiles" or _layer(module) in ("vouch.profiles", "vouch.cli"):
            continue
        # Servers built for one profile: the media server, and the MCP signer's
        # profile tools (robotics, reasoning, reputation, attribution).
        if module.startswith(("vouch.servers.media", "vouch.servers.mcp_signer")):
            continue
        # The Gemini Robotics integration guards robot tools, so it is built on
        # the robotics profile, and on no other.
        if module == "vouch.integrations.gemini_robotics" and target.startswith(
            "vouch.profiles.robotics"
        ):
            continue
        if (module, target) in ALLOWED_CORE_IMPORTS:
            continue
        problems.append(f"{module} imports {target}")
    assert problems == []


_BLOCK = """
import importlib.abc, sys
class Block(importlib.abc.MetaPathFinder):
    def find_spec(self, name, path=None, target=None):
        if name.split(".")[0] in {blocked!r}:
            raise ImportError(f"No module named {{name!r}} (blocked by the test)")
        return None
sys.meta_path.insert(0, Block())
try:
    import {module}
except ImportError as e:
    print(e)
else:
    print("imported")
"""


@pytest.mark.parametrize(
    "module,blocked,extra",
    [
        ("vouch.guard.fastapi", {"fastapi", "starlette"}, "fastapi"),
        ("vouch.guard.mcp", {"mcp"}, "mcp"),
        ("vouch.servers.mcp_signer", {"mcp"}, "mcp-signer"),
        ("vouch.servers.vitals.server", {"fastapi", "starlette"}, "vitals"),
        ("vouch.servers.media.server", {"fastapi", "pydantic"}, "media-server"),
    ],
)
def test_a_missing_extra_names_its_install_line(module, blocked, extra):
    out = _run(_BLOCK.format(blocked=sorted(blocked), module=module))
    if extra.startswith("mcp") and sys.version_info < (3, 10):
        # The mcp package needs Python 3.10 or newer, so on 3.9 the message
        # says that, since the install line could not work there.
        assert "needs Python 3.10 or newer" in out, out
        return
    assert f'pip install "vouch-protocol[{extra}]"' in out, out


def test_the_vitals_flags_load_without_fastapi():
    out = _run(_BLOCK.format(blocked=["fastapi", "starlette"], module="vouch.servers.vitals.flags"))
    assert out.strip() == "imported"


REMOVED = [
    "vouch.jcs", "vouch.multikey", "vouch.data_integrity", "vouch.did_web", "vouch.did_webvh",
    "vouch.keystore", "vouch.kms", "vouch.keyfile", "vouch.key_source", "vouch.vc", "vouch.nonce",
    "vouch.nesting", "vouch.grant_chain", "vouch.attenuation", "vouch.status_list",
    "vouch.revocation", "vouch.authority_state", "vouch.trust_entropy", "vouch.canary",
    "vouch.quorum", "vouch.intent_recheck", "vouch.lineage", "vouch.audit_trail",
    "vouch.transparency", "vouch.flight_recorder", "vouch.robotics", "vouch.pacing",
    "vouch.budget", "vouch.reputation", "vouch.media", "vouch.audio", "vouch.attribution",
    "vouch.transport", "vouch.reasoning", "vouch.bridge", "vouch.validator_server",
    "vouch.heartbeat.validator", "vouch.heartbeat.voucher", "vouch.servers.validator",
    "vouch.integrations.mcp", "vouch.fence", "vouch.scan", "vouch.onboard", "vouch.registry",
    "vouch.cache", "vouch.metrics", "vouch.async_verifier", "vouch.seal", "vouch.sidecar",
    "vouch.mcp", "vouch.shield", "vouch.gate", "vouch.trust_check", "vouch.mcp_guard",
]  # fmt: skip


@pytest.mark.parametrize("module", REMOVED)
def test_old_module_paths_are_gone(module):
    with pytest.raises(ModuleNotFoundError):
        importlib.import_module(module)
