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

import vouch  # noqa: E402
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
    from vouch.keys import KeyManager

    # The identity is saved with its ML-DSA key, so a signer made from
    # VOUCH_KEY finds that key when it is asked to sign post-quantum.
    ident = generate_identity(post_quantum=True)
    KeyManager().save_identity(ident)
    signer = Signer.from_keypair(ident)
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
    out = notary.delegate(
        action="read", target="files", resource="reports", to=other.did, max_spend=100
    )
    assert json.loads(out)["credentialSubject"]["intent"]["policy"] == {"maxSpend": 100}
    for bad in (-1, float("nan")):
        out = notary.delegate(action="read", target="files", resource="reports", max_spend=bad)
        assert "max_spend" in out and "proof" not in out


def test_a_refused_grant_comes_with_the_command_that_allows_it(own, tmp_path):
    """For the server's own rule and for the delegatee's: as many commands as
    it takes, each copied as it is."""
    import shlex

    from vouch import cli

    did, _ = own
    other, _ = _identity()
    path = tmp_path / "policy.json"
    path.write_text(
        json.dumps(
            {
                "version": 1,
                "signing": {"allowGrants": True},
                # Enough to sign for these, and not to hand them on.
                "rules": [
                    {
                        "did": did,
                        "allow": [
                            {"action": "read", "target": "files", "resource": "reports"},
                            {"action": "read", "target": "files", "resource": "reports/*"},
                        ],
                    }
                ],
            }
        )
    )
    ask = {"action": "read", "target": "files", "resource": "reports", "to": other.did}
    for who in (did, other.did):
        notary._use_policy(str(path))
        refusal = json.loads(notary.delegate(**ask))
        words = shlex.split(refusal["fix"][refusal["fix"].index("vouch policy init") :])
        assert words[words.index("--did") + 1] == who and words[-1] == "reports"
        assert cli.main(words[1:]) == 0
    notary._use_policy(str(path))
    assert json.loads(notary.delegate(**ask))["credentialSubject"]["intent"]["delegatee"]


def test_a_server_policy_does_not_let_this_server_sign_anything(own):
    """The file `vouch policy init --root` writes is about callers."""
    from vouch import delegate

    did, signer = own
    _, root = _identity()
    worker, _ = _identity()
    policy = {
        "version": 1,
        "target": "bank",
        "trust": {"roots": [root.get_did()]},
        "signing": {"allowGrants": True},
        "rules": [{"did": "*", "allow": [{"action": "*", "resource": "**"}]}],
    }
    notary._use_policy(policy)
    wire = {"action": "wire_money", "target": "bank", "resource": "accounts"}
    refusal = json.loads(notary.sign(**wire))
    assert refusal["error"] == "refused"
    # The grant is the way. A rule of its own would let it sign without one.
    assert refusal["fix"].endswith("pass the grant as parent")
    assert did in refusal["fix"]
    assert notary.check_action(did=did, **wire).startswith("DENY")
    assert notary.check_action(did=worker.did, **wire).startswith("ALLOW")

    # A grant from a root is what the "*" rule is for: this server signs under
    # it, and the credential works where the root is trusted.
    grant = json.dumps(delegate(**wire, to=did, signer=root, valid_seconds=600))
    signed = json.loads(notary.sign(**wire, parent=grant))
    assert vouch.verify(signed, trusted_root=[root.get_did()]).valid
    signed = json.loads(notary.sign(**wire, parent=grant, post_quantum=True))
    assert [p["cryptosuite"] for p in signed["proof"]] == ["eddsa-jcs-2022", "mldsa44-jcs-2024"]
    assert signed["credentialSubject"]["delegationChain"][0]["issuer"] == root.get_did()
    outside = notary.sign(**{**wire, "resource": "payroll"}, parent=grant)
    assert outside.startswith("Error issuing Vouch Credential") and "resource" in outside
    for bad in ("", "[]", "{}", "nope", "5"):
        assert "'parent' must be a grant" in notary.sign(**wire, parent=bad)
    stranger = delegate(**wire, to=did, signer=_identity()[1], valid_seconds=600)
    out = json.loads(notary.sign(**wire, parent=json.dumps(stranger)))
    assert out["error"] == "refused" and "does not start at one of" in out["fix"]

    # It hands the grant on only to a DID the rules name.
    assert json.loads(notary.delegate(**wire, to=worker.did))["error"] == "refused"
    out = json.loads(notary.delegate(**wire, to=worker.did, parent=grant))
    assert out["error"] == "refused" and worker.did in out["fix"]
    allow = [{"action": "wire_money", "resource": "**"}]
    policy["rules"].append({"did": worker.did, "allow": allow})
    notary._use_policy(policy)
    assert len(json.loads(notary.delegate(**wire, to=worker.did, parent=grant))) == 2
    out = json.loads(notary.delegate(**wire, to=worker.did, parent=json.dumps(stranger)))
    assert out["error"] == "refused"

    # A rule for this server's own DID works without a grant.
    policy["rules"].append({"did": did, "allow": allow})
    notary._use_policy(policy)
    assert json.loads(notary.sign(**wire))["credentialSubject"]["intent"]["action"] == "wire_money"


def test_the_starter_policy_lets_this_server_sign_nothing(own):
    """`vouch policy init` with no root: a "*" rule, and nobody trusted yet."""
    did, _ = own
    notary._use_policy(
        {
            "version": 1,
            "target": "bank",
            "trust": {"roots": []},
            "rules": [{"did": "*", "allow": [{"action": "*", "resource": "**"}]}],
        }
    )
    wire = {"action": "wire_money", "target": "bank", "resource": "accounts"}
    refusal = json.loads(notary.sign(**wire))
    assert (refusal["error"], refusal["reason"]) == ("refused", "unknown did")
    assert "this is not one" in refusal["fix"]
    assert notary.check_action(did=did, **wire).startswith("DENY")
    notary._amend_policy(signing={"allowAnyAction": True})
    assert json.loads(notary.sign(**wire))["issuer"] == did
    assert notary.check_action(did=did, **wire).startswith("ALLOW")


def test_a_grant_this_server_cannot_check_is_not_enough(own):
    """A did:web root with no pinned key: a real grant and a made-up one look
    the same here, so a "*" rule counts for neither."""
    from vouch import delegate

    did, _ = own
    company = "did:web:company.example"
    real, _ = _identity()
    fake, _ = _identity()
    wire = {"action": "wire_money", "target": "bank", "resource": "accounts"}

    def grant(key):
        signer = Signer(private_key=key.private_key_jwk, did=company)
        return json.dumps(delegate(**wire, to=did, signer=signer, valid_seconds=600))

    policy = {
        "version": 1,
        "target": "bank",
        "trust": {"roots": [company]},
        "rules": [{"did": "*", "allow": [{"action": "*", "resource": "**"}]}],
    }
    notary._use_policy(policy)
    for key in (real, fake):
        out = json.loads(notary.sign(**wire, parent=grant(key)))
        assert out["error"] == "refused"
        assert f"the grant from {company} cannot be checked here" in out["fix"]
        assert "trust.keys" in out["fix"]
    policy["trust"]["keys"] = {
        company: Signer(real.private_key_jwk, company).get_public_key_multikey()
    }
    notary._use_policy(policy)
    assert json.loads(notary.sign(**wire, parent=grant(real)))["issuer"] == did
    out = json.loads(notary.sign(**wire, parent=grant(fake)))
    assert out["error"] == "refused" and "signature does not verify" in out["fix"]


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
        "mldsa": agent.public_key_mldsa_multikey(),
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


def test_intent_freshness_needs_a_trusted_escrow_that_is_not_the_agent(own, tmp_path):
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
    # Not one this server revoked, however its DID is written.
    revoked = tmp_path / "vouch-revoked.json"
    rules = {"version": 1, "trust": {"issuers": [agent.did], "keys": trusted}}
    notary._use_policy({**rules, "checks": {"revokedList": str(revoked)}})
    escrow_key = escrow.get_public_key_multikey()
    for name in ("did:web:Escrow.example", f"did:key:{escrow_key}", escrow.did):
        revoked.write_text(json.dumps({"version": 1, "revoked": [{"did": name}]}))
        revoked.chmod(0o600)
        out = notary.check_intent_freshness(
            cred, pulse, tier="critical", escrow_public_key=escrow_key
        )
        assert out.startswith("REJECTED") and "this server revoked the escrow" in out, name
    notary._use_policy(rules)
    # A tier name the tool does not know is the strictest.
    out = notary.check_intent_freshness(cred, pulse, tier="critical ")
    assert not out.startswith("FRESH")


@pytest.mark.parametrize("as_text", [True, False])
def test_arguments_that_hold_json_work_over_a_connection(own, as_text):
    """The MCP SDK reads JSON text into an object before a tool gets it, and
    some clients send the object. A grant, a credential, a key and a snapshot
    are the same either way."""
    from test_guard_mcp_credential_forms import over_mcp

    did, me = own
    _, root = _identity()
    worker, _ = _identity()
    allow = [{"action": "read", "target": "files", "resource": "reports/**"}]
    rules = [{"did": did, "allow": allow}, {"did": worker.did, "allow": allow}]
    # Over a connection this server signs with both proofs, its default. A
    # did:key names its Ed25519 key alone, so the policy pins its ML-DSA key.
    pin = {"ed25519": me.get_public_key_multikey(), "mldsa": me.public_key_mldsa_multikey()}
    trust = {"roots": [root.did], "issuers": [did], "keys": {did: pin}}
    notary._use_policy(
        {"version": 1, "trust": trust, "signing": {"allowGrants": True}, "rules": rules}
    )
    grant = root.sign(
        {"action": "read", "target": "files", "resource": "reports", "delegatee": did},
        valid_seconds=900,
    )
    call = {"action": "read", "target": "files", "resource": "reports/q3"}

    def given(value):
        return json.dumps(value) if as_text else value

    def ask(tool, **arguments):
        refused, text, _ = over_mcp(notary.mcp, tool, arguments)
        assert not refused, text
        return text

    for parent in (grant, [grant]):
        signed = json.loads(ask("sign", **call, parent=given(parent), amount=5))
        assert signed["credentialSubject"]["delegationChain"], signed
        assert signed["credentialSubject"]["intent"]["amount"] == 5
        chain = json.loads(
            ask("delegate", **call, parent=given(parent), to=worker.did, valid_seconds=60)
        )
        assert [g["credentialSubject"]["intent"]["delegatee"] for g in chain] == [did, worker.did]
    assert ask("verify", credential_json=given(signed)).startswith("VERIFIED")
    ask("check_intent_freshness", credential_json=given(signed), last_pulse=signed["validFrom"])
    answer = ask("evaluate_freshness", snapshot_json=given({"not": "a list"}))
    assert "not valid JSON" not in answer
    # Text that is not JSON is still refused as that.
    assert "not valid JSON" in ask("sign", **call, parent="{nope")


def test_sign_takes_an_amount(own):
    did, _ = own
    notary._use_policy({"version": 1, "rules": [{"did": did, "allow": [INTENT]}]})
    signed = json.loads(notary.sign(**INTENT, amount=2.5))
    assert signed["credentialSubject"]["intent"]["amount"] == 2.5
    assert "amount" not in json.loads(notary.sign(**INTENT))["credentialSubject"]["intent"]
    for bad in (-1, float("nan"), float("inf")):
        assert "amount" in notary.sign(**INTENT, amount=bad)


def test_a_capped_grant_needs_an_amount_and_says_so(own):
    did, _ = own
    _, root = _identity()
    notary._use_policy({"version": 1, "rules": [{"did": did, "allow": [INTENT]}]})
    grant = root.sign({**INTENT, "delegatee": did, "policy": {"maxSpend": 10}}, valid_seconds=900)
    said = notary.sign(**INTENT, parent=json.dumps(grant))
    assert "must state what it spends (intent.amount" in said
    assert "proof" in json.loads(notary.sign(**INTENT, parent=json.dumps(grant), amount=0))
    said = notary.sign(**INTENT, parent=json.dumps(grant), amount=11)
    assert "this spends 11" in said and "allows at most 10 (maxSpend)" in said


def test_an_amount_under_a_grant_in_one_currency_is_signed_in_it(own):
    did, _ = own
    _, root = _identity()
    tree = {**INTENT, "resource": INTENT["resource"] + "/**"}  # what a grant covers
    helper = _identity()[1].did
    rules = [{"did": d, "allow": [INTENT, tree]} for d in (did, helper)]
    notary._use_policy({"version": 1, "signing": {"allowGrants": True}, "rules": rules})
    inr = {"maxSpend": 10, "currency": "INR"}
    grant = root.sign({**INTENT, "delegatee": did, "policy": inr}, valid_seconds=900)
    one = {**INTENT, "resource": INTENT["resource"] + "/a"}
    said = notary.sign(**one, parent=json.dumps(grant), amount=5)
    assert said.startswith("{") and "proof" in said, said
    assert json.loads(said)["credentialSubject"]["intent"]["currency"] == "INR"
    said = notary.delegate(**INTENT, to=helper, parent=json.dumps(grant), max_spend=5)
    assert said.startswith("["), said
    sub = json.loads(said)[-1]  # under a grant, the whole chain
    assert sub["credentialSubject"]["intent"]["policy"] == {"maxSpend": 5, "currency": "INR"}
