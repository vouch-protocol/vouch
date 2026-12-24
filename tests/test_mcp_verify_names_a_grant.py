"""The MCP signer's verify tool says plainly when a credential is a grant.

A grant hands authority on to its delegatee, which signs its own credential
for each call. So the verify tool checks a grant as a grant, names the
delegatee, and says the grant is not a credential for a call. A caller who
names the call it expects (expected_action, expected_target or
expected_resource) is refused, and the grant is not used up. A credential
whose intent names a delegatee that is not a DID is a malformed grant. The
tool reads "is this a grant" the way vouch.verify and the guard do.
"""

import json
import os

import pytest

pytest.importorskip("mcp", reason="the MCP signer needs the MCP SDK (Python 3.10 or later)")

from vouch import Signer, generate_identity  # noqa: E402

INTENT = {"action": "delete", "target": "payroll", "resource": "all/"}


@pytest.fixture()
def notary(monkeypatch):
    from vouch.autosign import reset_default_signer
    from vouch.servers import mcp_signer

    own = generate_identity()
    monkeypatch.setenv("VOUCH_KEY", own.private_key_jwk)
    monkeypatch.setenv("VOUCH_DID", own.did)
    monkeypatch.setattr(mcp_signer, "_STATE_DIR", None)
    reset_default_signer()
    yield mcp_signer
    mcp_signer._use_policy(None)
    mcp_signer._policy_cache.clear()
    for name in ("VOUCH_KEY", "VOUCH_DID"):
        os.environ.pop(name, None)
    reset_default_signer()


def _signer():
    kp = generate_identity()
    return Signer(private_key=kp.private_key_jwk, did=kp.did)


def _trusting(notary, *dids):
    notary._use_policy(
        {"version": 1, "trust": {"issuers": list(dids)}, "checks": {"revocation": False}}
    )


def test_a_grant_verifies_as_a_grant_and_says_so(notary):
    boss, worker = _signer(), _signer()
    _trusting(notary, boss.did)
    grant = boss.sign(intent=dict(INTENT, delegatee=worker.did), valid_seconds=600)
    out = notary.verify(json.dumps(grant))
    assert out.startswith("VERIFIED\n")
    assert f"\n  delegatee: {worker.did}" in out
    assert out.endswith(
        f"\n  This is a delegation grant to {worker.did}: it is not a credential for a call."
    )


@pytest.mark.parametrize(
    "expected",
    [
        {"expected_action": "delete"},
        {"expected_target": "payroll"},
        {"expected_resource": "all/"},
        {"expected_action": "delete", "expected_target": "payroll"},
    ],
)
def test_a_grant_is_refused_when_a_call_is_expected(notary, expected):
    from vouch.servers.mcp_signer import GRANT_NOT_A_CALL

    boss, worker = _signer(), _signer()
    _trusting(notary, boss.did)
    grant = json.dumps(boss.sign(intent=dict(INTENT, delegatee=worker.did), valid_seconds=600))
    assert notary.verify(grant, **expected) == f"REJECTED: {GRANT_NOT_A_CALL}"
    # Refused before anything was checked or remembered: still unused.
    assert notary.verify(grant).startswith("VERIFIED\n")


def test_a_call_credential_answer_is_unchanged(notary):
    boss = _signer()
    _trusting(notary, boss.did)
    call = boss.sign(intent=INTENT, valid_seconds=60)
    out = notary.verify(json.dumps(call), expected_action="delete", expected_target="payroll")
    assert out == (
        "VERIFIED\n"
        f"  issuer:   {boss.did}\n"
        "  action:   delete\n"
        "  target:   payroll\n"
        "  resource: all/"
    )


@pytest.mark.parametrize("delegatee", ["", None, 7, {"id": "x"}])
def test_a_delegatee_that_is_not_a_did_is_a_malformed_grant(notary, delegatee):
    from vouch.servers.mcp_signer import MALFORMED_GRANT

    boss, worker = _signer(), _signer()
    _trusting(notary, boss.did)
    # A signer will not make one, so the member is changed after signing.
    cred = boss.sign(intent=dict(INTENT, delegatee=worker.did), valid_seconds=600)
    cred["credentialSubject"]["intent"]["delegatee"] = delegatee
    out = notary.verify(json.dumps(cred))
    assert out == f"REJECTED: {MALFORMED_GRANT}"
    # The answer never asks for an argument this tool does not take.
    assert "as_grant" not in out


def test_a_forged_grant_is_rejected(notary):
    boss, worker = _signer(), _signer()
    _trusting(notary, boss.did)
    grant = boss.sign(intent=dict(INTENT, delegatee=worker.did), valid_seconds=600)
    grant["credentialSubject"]["intent"]["resource"] = "everything/"
    assert notary.verify(json.dumps(grant)).startswith("REJECTED")


def test_a_grant_from_an_untrusted_issuer_is_untrusted(notary):
    boss, stranger, worker = _signer(), _signer(), _signer()
    _trusting(notary, boss.did)
    grant = stranger.sign(intent=dict(INTENT, delegatee=worker.did), valid_seconds=600)
    assert notary.verify(json.dumps(grant)).startswith("UNTRUSTED ISSUER")
