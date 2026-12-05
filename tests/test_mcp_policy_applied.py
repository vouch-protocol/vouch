"""The MCP signer's checking tools apply the whole policy.

verify and check_revocation verify under the server's policy (its pinned
keys, network.didResolution, credential limits and checks);
check_intent_freshness trusts no issuer the policy does not name, a did:key
included; delegate issues grants only with signing.allowGrants; an empty
--policy never reads a policy file from the working folder.
"""

from __future__ import annotations

import json

import pytest

pytest.importorskip("mcp", reason="MCP SDK not installed")

from vouch import Signer  # noqa: E402
from vouch.autosign import reset_default_signer  # noqa: E402
from vouch.keys import generate_identity  # noqa: E402
from vouch.servers import mcp_signer as notary  # noqa: E402

PARTNER = "did:web:partner.example"
INTENT = {"action": "read", "target": "t", "resource": "r"}


def _identity():
    ident = generate_identity()
    return ident, Signer(private_key=ident.private_key_jwk, did=ident.did)


@pytest.fixture
def own(monkeypatch):
    ident, signer = _identity()
    monkeypatch.setenv("VOUCH_KEY", ident.private_key_jwk)
    monkeypatch.setenv("VOUCH_DID", ident.did)
    monkeypatch.setattr(notary, "_AAT_CHAIN", None)
    monkeypatch.setattr(notary, "_AAT_ROOT_KEY", None)
    notary._use_policy(None)
    reset_default_signer()
    yield ident.did, signer
    reset_default_signer()
    notary._policy_cache.clear()


@pytest.fixture
def partner_keys(monkeypatch):
    """The pinned key and an attacker's key, both signing as PARTNER, with the
    partner's web host serving the attacker's key."""
    real, _ = _identity()
    attacker, _ = _identity()
    real_signer = Signer(private_key=real.private_key_jwk, did=PARTNER)
    attacker_signer = Signer(private_key=attacker.private_key_jwk, did=PARTNER)
    fetched = []

    def fake_document(did, *args, **kwargs):
        from vouch.did import web as did_web

        fetched.append(did)
        return did_web.DIDDocument.from_json(
            {
                "id": PARTNER,
                "verificationMethod": [
                    {
                        "id": PARTNER + "#key-1",
                        "type": "Multikey",
                        "controller": PARTNER,
                        "publicKeyMultibase": attacker_signer.get_public_key_multikey(),
                    }
                ],
                "assertionMethod": [PARTNER + "#key-1"],
            }
        )

    from vouch import verifier

    monkeypatch.setattr(verifier, "_fetch_document", fake_document)
    return real_signer, attacker_signer, fetched


def test_verify_uses_the_pinned_key_not_the_did_document(own, partner_keys):
    real, attacker, fetched = partner_keys
    notary._use_policy(
        {
            "version": 1,
            "trust": {"keys": {PARTNER: real.get_public_key_multikey()}},
            "network": {"didResolution": False},
        }
    )
    assert notary.verify(json.dumps(attacker.sign(INTENT))).startswith("REJECTED")
    assert notary.verify(json.dumps(real.sign(INTENT))).startswith("VERIFIED")
    assert fetched == []


def test_verify_applies_the_credential_limits(own, partner_keys):
    real, _attacker, _fetched = partner_keys
    pinned = {PARTNER: real.get_public_key_multikey()}
    notary._use_policy(
        {"version": 1, "trust": {"keys": pinned}, "credential": {"maxLifetime": "60s"}}
    )
    long_lived = json.dumps(real.sign(INTENT, valid_seconds=3000))
    assert notary.verify(long_lived).startswith("REJECTED")
    notary._use_policy(
        {"version": 1, "trust": {"keys": pinned}, "credential": {"requirePostQuantum": True}}
    )
    assert notary.verify(json.dumps(real.sign(INTENT))).startswith("REJECTED")


def test_verify_still_accepts_this_servers_own_credential(own):
    did, signer = own
    assert notary.verify(json.dumps(signer.sign(INTENT))).startswith("VERIFIED")


def test_check_intent_freshness_refuses_an_unlisted_did_key(own):
    _, stranger = _identity()
    notary._use_policy({"version": 1, "trust": {"issuers": [PARTNER]}})
    cred = stranger.sign(INTENT)
    out = notary.check_intent_freshness(json.dumps(cred), last_pulse="2026-01-01T00:00:00Z")
    assert out.startswith("UNTRUSTED ISSUER")


def test_delegate_needs_allow_grants(own):
    did, _ = own
    other, _ = _identity()
    allow = [{"action": "read", "target": "files", "resource": "reports/**"}]
    rules = [{"did": did, "allow": allow}, {"did": other.did, "allow": allow}]
    notary._use_policy({"version": 1, "signing": {"allowGrants": False}, "rules": rules})
    out = notary.delegate(
        action="read", target="files", resource="reports", to=other.did, valid_seconds=600
    )
    refusal = json.loads(out)
    assert refusal["error"] == "refused"
    assert "signing.allowGrants" in refusal["reason"]
    notary._use_policy({"version": 1, "signing": {"allowGrants": True}, "rules": rules})
    out = notary.delegate(
        action="read", target="files", resource="reports", to=other.did, valid_seconds=600
    )
    assert json.loads(out)["credentialSubject"]["intent"]["delegatee"] == other.did


def test_an_empty_policy_argument_never_reads_the_working_folder(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "vouch-policy.json").write_text(
        json.dumps({"version": 1, "signing": {"allowAnyAction": True, "allowGrants": True}})
    )
    home = tmp_path / "home"
    env = {"VOUCH_DIR": str(home), "VOUCH_POLICY": ""}
    chosen = notary._startup_policy_path("", env)
    assert chosen == str(home / "policy.json")
    assert notary._startup_policy_path("", dict(env, VOUCH_POLICY="/etc/p.json")) == "/etc/p.json"
    assert notary._startup_policy_path("given.json", env) == "given.json"
    # Without --policy too: never the working folder's file.
    assert notary._startup_policy_path(None, env) == str(home / "policy.json")


def test_the_gemini_extension_does_not_run_in_the_workspace():
    import os

    here = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(here, "..", "gemini-extension", "gemini-extension.json")) as handle:
        manifest = json.load(handle)
    server = manifest["mcpServers"]["vouch"]
    assert "cwd" not in server
    assert server["args"] == ["--policy", "${VOUCH_POLICY}"]


def _reasoned(agent, escrow):
    from datetime import datetime, timedelta, timezone

    from vouch.profiles import reasoning as r

    intent = {"action": "pay", "target": "bank", "resource": "acct/1"}
    just = r.build_justification(
        intent, [r.evidence_anchor("user asked", "urn:msg:1", evidence=b"x")]
    )
    now = datetime.now(timezone.utc)
    receipt = r.build_escrow_receipt(
        escrow,
        agent_did=agent.did,
        committed_digest=r.justification_digest(just),
        deposited_at=now - timedelta(seconds=5),
    )
    cred = r.sign_reasoned_action(agent, intent=intent, justification=just, escrow_receipt=receipt)
    pulse = (now - timedelta(seconds=30)).strftime("%Y-%m-%dT%H:%M:%SZ")
    return json.dumps(cred), pulse


def test_intent_freshness_applies_the_policys_post_quantum_rules(own):
    import vouch

    k = vouch.generate_identity(post_quantum=True)
    agent = Signer.from_keypair(k)
    _, escrow = _identity()
    pin = {
        "ed25519": agent.get_public_key_multikey(),
        "mldsa44": agent.public_key_mldsa44_multikey(),
    }
    notary._use_policy(
        {
            "version": 1,
            "trust": {
                "keys": {k.did: pin, "did:web:escrow.example": escrow.get_public_key_multikey()}
            },
        }
    )
    cred, pulse = _reasoned(agent, escrow)
    out = notary.check_intent_freshness(
        cred, pulse, tier="critical", escrow_public_key=escrow.get_public_key_multikey()
    )
    assert out.startswith("REJECTED") and "post-quantum" in out


def test_intent_freshness_needs_a_trusted_escrow_that_is_not_the_agent(own):
    agent_id, agent = _identity()
    escrow_id, escrow = _identity()
    trusted = {"did:web:escrow.example": escrow.get_public_key_multikey()}
    notary._use_policy({"version": 1, "trust": {"issuers": [agent.did], "keys": trusted}})
    cred, pulse = _reasoned(agent, agent)
    out = notary.check_intent_freshness(
        cred, pulse, tier="critical", escrow_public_key=agent.get_public_key_multikey()
    )
    assert out.startswith("REJECTED") and "own key" in out
    cred, pulse = _reasoned(agent, escrow)
    stranger_id, stranger = _identity()
    out = notary.check_intent_freshness(
        cred, pulse, tier="critical", escrow_public_key=stranger.get_public_key_multikey()
    )
    assert out.startswith("REJECTED") and "trusts" in out
    out = notary.check_intent_freshness(
        cred, pulse, tier="critical", escrow_public_key=escrow.get_public_key_multikey()
    )
    assert out.startswith("FRESH"), out
    # A tier name the tool does not know is the strictest.
    out = notary.check_intent_freshness(cred, pulse, tier="critical ")
    assert not out.startswith("FRESH")
