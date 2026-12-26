"""
Vouch Protocol: cryptographic identity, signed intent and continuous trust
for AI agents.

``import vouch`` gives the names most programs need: sign a call, verify a
credential, delegate, revoke, guard a tool, run a heartbeat session and keep
an audit trail. Each name loads its module the first time it is used, so
``import vouch`` itself stays small and fast.

Everything else is at its full module path, for example
``vouch.crypto.jcs.canonicalize`` or ``vouch.heartbeat.canary.CanaryChain``.
Profiles (robotics, pacing, budgets, reputation, media, transport,
reasoning) are under ``vouch.profiles``, servers under ``vouch.servers``,
operator tools under ``vouch.tools`` and framework signers under
``vouch.integrations``; none of them is loaded by ``import vouch``.
"""

from vouch._version import __version__
from vouch.exceptions import PolicyError, VouchError

#: Every other top-level name, and the module that defines it. Loaded on
#: first use.
_LAZY = {
    # identity and keys
    "Agent": "vouch.agent",
    "AgentIdentity": "vouch.agent",
    "KeyPair": "vouch.keys",
    "generate_identity": "vouch.keys",
    "KeyStore": "vouch.keys.store",
    "open_keystore": "vouch.keys.store",
    "resolve_did": "vouch.did.resolve",
    # sign
    "Signer": "vouch.signer",
    "sign": "vouch.signer",
    "sign_intent": "vouch.autosign",
    "signed": "vouch.autosign",
    "sign_tools": "vouch.autosign",
    "current_credential": "vouch.autosign",
    # verify
    "Verifier": "vouch.verifier",
    "verify": "vouch.verifier",
    "Passport": "vouch.verifier",
    "CredentialPassport": "vouch.verifier",
    "VerifyOutcome": "vouch.verifier",
    "VerificationError": "vouch.verifier",
    # delegate
    "delegate": "vouch.autosign",
    "grant_chain": "vouch.delegation.grants",
    "grant_digest": "vouch.delegation.grants",
    # revoke and status
    "StatusList": "vouch.status.list",
    "build_status_list_credential": "vouch.status.list",
    "verify_status": "vouch.status.list",
    "RevocationRegistry": "vouch.status.registry",
    # guard and policy
    "Guard": "vouch.guard",
    "Call": "vouch.guard",
    "Decision": "vouch.guard",
    "Policy": "vouch.policy",
    "load_policy": "vouch.policy",
    # heartbeat
    "HeartbeatSession": "vouch.heartbeat.session",
    "HeartbeatScheduler": "vouch.heartbeat.scheduler",
    "HeartbeatValidator": "vouch.heartbeat.validator",
    "Watcher": "vouch.heartbeat.watcher",
    "HeartbeatRefused": "vouch.heartbeat.watcher",
    "verify_session_voucher": "vouch.heartbeat.voucher",
    "evaluate_trust": "vouch.heartbeat.trust",
    # accountability
    "AuditTrail": "vouch.accountability.audit_trail",
    "commit_outcome": "vouch.accountability.outcomes",
    "verify_commitment": "vouch.accountability.outcomes",
    "attest_outcome": "vouch.accountability.outcomes",
    "verify_attestation": "vouch.accountability.outcomes",
}

__all__ = sorted(["__version__", "VouchError", "PolicyError", *_LAZY])


def __getattr__(name):
    """Load a top-level name from its module the first time it is used."""
    module_name = _LAZY.get(name)
    if module_name is None:
        raise AttributeError(f"module 'vouch' has no attribute {name!r}")
    import importlib

    value = getattr(importlib.import_module(module_name), name)
    globals()[name] = value
    return value


def __dir__():
    return sorted(set(globals()) | set(_LAZY))
