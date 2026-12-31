"""Smoke tests for the MCP signer server (vouch.servers.mcp_signer).

These prove the package imports, the server object is the official SDK's
high-level server type with the expected tools registered, and the server's
signing path produces a credential that verifies. They pass against both
mcp 1.x (FastMCP) and mcp 2.x (MCPServer, the 2026-07-28 protocol revision).
"""

import asyncio

import pytest
import json
import os

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from jwcrypto.common import base64url_decode

from vouch import Verifier, generate_identity


pytest.importorskip("mcp", reason="the MCP signer needs the MCP SDK (Python 3.10 or later)")


@pytest.fixture(autouse=True)
def _restore_environment(monkeypatch):
    """These tests set VOUCH_KEY and VOUCH_DID and point the server at a
    policy; put both back afterwards, for the tests that run next. Each test
    starts with no authority epochs published (kept in memory)."""
    from vouch.servers import mcp_signer

    for name in ("VOUCH_KEY", "VOUCH_DID"):
        monkeypatch.setenv(name, "")  # recorded, so it is put back afterwards
        monkeypatch.delenv(name)
    monkeypatch.setattr(mcp_signer, "_STATE_DIR", None)
    monkeypatch.setattr(mcp_signer, "_authority_epochs", {})
    yield
    mcp_signer._use_policy(None)


def test_package_exports():
    from vouch.servers import mcp_signer as vouch_mcp

    assert callable(vouch_mcp.main)
    # mcp 1.x names the high-level server class FastMCP; mcp 2.x (the
    # 2026-07-28 protocol revision) renamed it MCPServer.
    assert type(vouch_mcp.mcp).__name__ in ("FastMCP", "MCPServer")


def test_registered_tool_names():
    from vouch.servers import mcp_signer as vouch_mcp

    tools = asyncio.run(vouch_mcp.mcp.list_tools())
    names = {t.name for t in tools}
    assert {
        "sign",
        "verify",
        "create_session",
        "check_revocation",
        "get_identity",
        "job_status",
        "evaluate_freshness",
        "verify_disconnected_edge",
        "scan",
        "decode_did",
        "delegate",
        "check_action",
        "check_trust",
        "disclose_ai_origin",
        "create_authority_state",
        "verify_authority_state",
        "check_authority_freshness",
        "reputation",
        "attribute",
        "robot_check_action",
        "robot_check_conformance",
        "robot_verify_conformance_attestation",
        "robot_verify_credential",
        "pacing_check_advancement",
        "pacing_verify_threshold",
        "pacing_verify_oversight",
    } <= names


def _configure(kp):
    """Set the identity and a Shield rules file that lets it sign the test intent.

    The server only signs what its rules allow, so each test writes rules for
    its own DID. The rules path is read when the server module loads, so it is
    set on the module and the cached Shield is dropped.
    """
    import tempfile

    os.environ["VOUCH_KEY"] = kp.private_key_jwk
    os.environ["VOUCH_DID"] = kp.did
    from vouch.autosign import reset_default_signer

    reset_default_signer()
    from vouch.servers import mcp_signer as server

    rules = {
        "version": 1,
        "rules": [
            {
                "did": kp.did,
                "allow": [
                    {
                        "action": "read",
                        "target": "https://api.example.com",
                        "resource": "customer:*",
                    }
                ],
            }
        ],
    }
    import atexit

    handle, path = tempfile.mkstemp(suffix=".json")
    with os.fdopen(handle, "w") as fh:
        json.dump(rules, fh)
    atexit.register(os.remove, path)
    server._use_policy(path)
    return server


def test_sign_and_verify_roundtrip_offline_key():
    # did:web cannot be resolved offline in a test. For its own DID the
    # verify tool uses the server's own key.
    kp = generate_identity("agent.example.com")
    server = _configure(kp)

    out = server.sign("read", "https://api.example.com", "customer:123")
    cred = json.loads(out)
    assert cred["proof"]["cryptosuite"] == "eddsa-jcs-2022"

    pub = Ed25519PublicKey.from_public_bytes(base64url_decode(json.loads(kp.public_key_jwk)["x"]))
    # replay_store=False: this check must not use up the credential before
    # the verify tool sees it (each verifier accepts a credential once).
    ok, _ = Verifier.verify(cred, public_key=pub, replay_store=False)
    assert ok is True

    # The verify tool accepts the genuine credential...
    assert server.verify(out).startswith("VERIFIED")
    # ...and rejects a tampered one.
    bad = json.loads(out)
    bad["proof"]["proofValue"] = "z" + ("2" * (len(bad["proof"]["proofValue"]) - 1))
    assert server.verify(json.dumps(bad)).startswith("REJECTED")


def test_verify_resolves_did_key_and_rejects_forgery():
    # did:key is self-certifying (the key is in the DID), so the no-key path
    # resolves it offline. This is the regression guard for the fail-open bug:
    # a forged or tampered credential must be REJECTED, not VERIFIED.
    from vouch.identity.root_of_trust import generate_did_key_identity

    kp = generate_did_key_identity()
    assert kp.did.startswith("did:key:")
    server = _configure(kp)

    out = server.sign("read", "https://api.example.com", "customer:123")

    # Genuine credential, no key passed -> resolver fetches it from the DID.
    assert "VERIFIED" in server.verify(out)

    # Corrupted signature, no key passed -> must be rejected.
    bad_sig = json.loads(out)
    bad_sig["proof"]["proofValue"] = "z" + ("2" * (len(bad_sig["proof"]["proofValue"]) - 1))
    assert "REJECTED" in server.verify(json.dumps(bad_sig))

    # Tampered intent, no key passed -> must be rejected.
    bad_intent = json.loads(out)
    bad_intent["credentialSubject"]["intent"]["action"] = "delete"
    assert "REJECTED" in server.verify(json.dumps(bad_intent))


def test_sign_refuses_an_intent_the_rules_do_not_allow():
    kp = generate_identity("agent.example.com")
    server = _configure(kp)
    refused = json.loads(server.sign("delete", "https://api.example.com", "customer:123"))
    assert refused["error"] == "refused"
    assert "proof" not in refused


def test_verify_fails_closed_when_key_unresolvable(monkeypatch):
    # A trusted did:web that cannot be resolved must yield REJECTED, never
    # VERIFIED on structural checks alone.
    from vouch import Signer

    server = _configure(generate_identity("agent.example.com"))
    other = generate_identity("unresolvable.example.invalid")
    server._amend_policy(trust={"issuers": other.did})
    signer = Signer(private_key=other.private_key_jwk, did=other.did)
    out = json.dumps(
        signer.sign({"action": "read", "target": "https://api.example.com", "resource": "c:1"})
    )
    assert server.verify(out).startswith("REJECTED")
    # A key passed by the caller does not stand in for the issuer's own key.
    rejected = server.verify(out, public_key=other.public_key_jwk)
    assert rejected.startswith("REJECTED")
    # The note ends the verdict; the server's help line may follow it.
    assert rejected.split(f"\n{server.HELP_PREFIX}")[0].endswith(server.KEY_NOT_USED_NOTE)
