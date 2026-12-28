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
]

#: Defaults left as they are in every test.
KEPT: List[Tuple[str, str, str]] = [
    ("vouch.tools.onboard", "run_wizard", "post_quantum"),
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
