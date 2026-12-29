"""The Ed25519-alone defaults, for tests that are about something else.

Vouch Protocol signs with two proofs (Ed25519 and ML-DSA) and verifiers
require the post-quantum proof, by default. Most tests here check one other
rule (a grant's narrowing, a guard's rules, a status list) with identities
that hold an Ed25519 key alone. ``tests/conftest.py`` runs each of them with
the opt-out: every default below reads False, as if the test passed
``post_quantum=False`` and ``require_post_quantum=False`` itself.

A test about the post-quantum defaults runs with the real ones: mark it
``@pytest.mark.post_quantum_default`` (or the whole module with
``pytestmark``). tests/test_pq_default.py checks that this list names every
default of the package, so a new one cannot be missed.
"""

import importlib
import inspect
from typing import Any, List, Tuple

#: (module, attribute path, parameter): each default that turns post-quantum on.
DEFAULTS: List[Tuple[str, str, str]] = [
    # A new identity holds an Ed25519 key alone, as before: its own ML-DSA
    # key would ask for its proof on every credential it checks.
    ("vouch.keys", "generate_identity", "post_quantum"),
    ("vouch.signer", "Signer.sign", "post_quantum"),
    ("vouch.signer", "Signer.sign_status_list", "post_quantum"),
    ("vouch.agent", "AgentIdentity.sign", "post_quantum"),
    ("vouch.agent", "AgentIdentity.delegate", "post_quantum"),
    ("vouch.agent", "AgentIdentity.verify", "require_post_quantum"),
    ("vouch.autosign", "sign_intent", "post_quantum"),
    ("vouch.autosign", "_sign_under", "post_quantum"),
    ("vouch.verifier", "Verifier.__init__", "require_post_quantum"),
    ("vouch.verifier", "Verifier.verify", "require_post_quantum"),
    ("vouch.verifier", "_status_list_passes", "require_post_quantum"),
    ("vouch.verifier", "verify_delegation_chain", "require_post_quantum"),
    ("vouch.identity.fleet", "verify_delegated_chain", "require_post_quantum"),
    ("vouch.identity.fleet", "enroll_device", "post_quantum"),
    ("vouch.delegation.replica", "issue_replica_identity", "post_quantum"),
    ("vouch.status.list", "_check_list", "require_post_quantum"),
    ("vouch.status.list", "check_credential_status", "require_post_quantum"),
    ("vouch.policy", "CredentialPolicy.__init__", "require_post_quantum"),
    ("vouch.servers.mcp_signer", "sign", "post_quantum"),
    ("vouch.servers.sidecar.client", "SidecarClient.sign", "post_quantum"),
    ("vouch.integrations._toolsign", "CallSigner.__init__", "post_quantum"),
    ("vouch.integrations.llama_index", "sign_tools", "post_quantum"),
    ("vouch.integrations.safetensors", "sign_safetensors", "post_quantum"),
    ("vouch.integrations.mlflow", "sign_model", "post_quantum"),
    ("vouch.integrations.pydantic_ai", "sign_toolset", "post_quantum"),
    ("vouch.integrations.a2a", "sign_agent_card", "post_quantum"),
    ("vouch.integrations.agent_framework", "sign_tools", "post_quantum"),
    ("vouch.integrations.agent_framework", "signing_middleware", "post_quantum"),
    ("vouch._mcp_sign", "CallSigning.__init__", "post_quantum"),
    ("vouch._mcp_call", "call_tool", "post_quantum"),
    ("vouch.agent", "AgentIdentity.call", "post_quantum"),
    ("vouch.autosign", "signed", "post_quantum"),
    ("vouch.autosign", "delegate", "post_quantum"),
    ("vouch.integrations.langchain.mcp", "SignEachCall.__init__", "post_quantum"),
    ("vouch.integrations.langchain.mcp", "sign_adapter_tool", "post_quantum"),
    ("vouch.integrations.strands", "sign_tools", "post_quantum"),
    ("vouch.integrations.strands", "signing_middleware", "post_quantum"),
    ("vouch.integrations.claude_agent_sdk", "sign_tools", "post_quantum"),
    ("vouch.integrations.claude_agent_sdk", "signing_hook", "post_quantum"),
    ("vouch.integrations.openai", "signed_tool", "post_quantum"),
    ("vouch.integrations.openai", "_sign_function_tool", "post_quantum"),
    ("vouch.profiles.media.c2pa", "bind_identity", "post_quantum"),
    ("vouch.profiles.media.c2pa", "MediaSigner.__init__", "post_quantum"),
    ("vouch.profiles.media.c2pa", "sign_image", "post_quantum"),
    ("vouch.profiles.media.c2pa", "MediaVerifier.__init__", "require_post_quantum"),
    ("vouch.profiles.media.c2pa", "verify_c2pa_bytes", "require_post_quantum"),
    ("vouch.profiles.media.c2pa", "verify_image", "require_post_quantum"),
    ("vouch.profiles.media.audio", "AudioSigner.__init__", "post_quantum"),
    ("vouch.profiles.media.audio", "AudioVerifier.__init__", "require_post_quantum"),
    ("vouch.identity.root_of_trust", "build_root_of_trust", "post_quantum"),
    ("vouch.identity.root_of_trust", "build_recognized_issuer", "post_quantum"),
    ("vouch.identity.root_of_trust", "build_agent_identity_credential", "post_quantum"),
    ("vouch.identity.root_of_trust", "_sign", "post_quantum"),
    ("vouch.identity.root_of_trust", "verify_identity_chain", "require_post_quantum"),
    ("vouch.identity.root_of_trust", "verify_bundle", "require_post_quantum"),
    (
        "vouch.profiles.robotics.root_identity",
        "build_robot_identity_credential",
        "post_quantum",
    ),
    (
        "vouch.profiles.robotics.root_identity",
        "verify_robot_identity_chain",
        "require_post_quantum",
    ),
    ("vouch.profiles.reasoning", "sign_reasoned_action", "post_quantum"),
    ("vouch.profiles.reasoning", "build_escrow_receipt", "post_quantum"),
    ("vouch.profiles.reasoning", "reseal_intent", "post_quantum"),
    ("vouch.profiles.reasoning", "LocalEscrow.__init__", "post_quantum"),
    ("vouch.profiles.reasoning", "_attach_proof", "post_quantum"),
    ("vouch.profiles.reasoning", "check_reasoned_action", "require_post_quantum"),
    ("vouch.profiles.reasoning", "verify_reasoned_action", "require_post_quantum"),
    ("vouch.heartbeat.intent", "verify_escrow_receipt", "require_post_quantum"),
    ("vouch.heartbeat.intent", "verify_intent_freshness", "require_post_quantum"),
    ("vouch.guard._freshness", "intent_refusal", "require_post_quantum"),
    ("vouch.did.webvh", "create_log", "post_quantum"),
]

#: Defaults left as they are in every test.
KEPT: List[Tuple[str, str, str]] = [
    ("vouch.tools.onboard", "run_wizard", "post_quantum"),
    # The robot credential tests are about post-quantum checking, so each
    # one says what it wants.
    ("vouch.profiles.robotics.pq", "verify_robot_credential", "require_post_quantum"),
]


def function_of(module: str, path: str) -> Any:
    """The plain function behind ``module.path`` (a staticmethod or a tool
    wrapper included), or None when its module cannot be imported here."""
    try:
        found: Any = importlib.import_module(module)
    except ImportError:
        return None
    for part in path.split("."):
        found = (
            inspect.getattr_static(found, part) if inspect.isclass(found) else getattr(found, part)
        )
        if isinstance(found, (staticmethod, classmethod)):
            found = found.__func__
    return inspect.unwrap(found)


def apply(monkeypatch: Any) -> None:
    """Turn every default in :data:`DEFAULTS` off for one test."""
    for module, path, name in DEFAULTS:
        func = function_of(module, path)
        if func is None:
            continue
        kw = func.__kwdefaults__ or {}
        if name in kw:
            monkeypatch.setitem(kw, name, False)
            continue
        code = func.__code__
        positional = code.co_varnames[: code.co_argcount]
        defaults = list(func.__defaults__ or ())
        index = positional.index(name) - (len(positional) - len(defaults))
        if index < 0 or defaults[index] is not True:
            raise AssertionError(f"{module}.{path} has no default for {name}")
        defaults[index] = False
        monkeypatch.setattr(func, "__defaults__", tuple(defaults))


def apply_here() -> None:
    """Turn the defaults off for the rest of this process: for a vector
    generator whose cases are about something else. Every request it writes
    still says requirePostQuantum or postQuantum itself, so a language that
    replays it with its own defaults gets the same answer."""
    import pytest

    apply(pytest.MonkeyPatch())
