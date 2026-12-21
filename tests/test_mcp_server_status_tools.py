"""vouch-mcp status and freshness tools: trust first, signed lists, signatures checked."""

from __future__ import annotations

import base64
import copy
import json
from datetime import datetime, timedelta, timezone

import pytest

pytest.importorskip("mcp", reason="MCP SDK not installed")

from vouch import Signer
from vouch.crypto import data_integrity, multikey
from vouch.profiles import reasoning
from vouch.status import list as sl
from vouch.autosign import reset_default_signer  # noqa: E402
from vouch.servers import mcp_signer as notary
from vouch.keys import generate_identity  # noqa: E402

URL = "https://status.example/list/1"


def _did_key_identity():
    keypair = generate_identity()
    raw = base64.urlsafe_b64decode(json.loads(keypair.public_key_jwk)["x"] + "==")
    did = "did:key:" + multikey.encode_ed25519_public(raw)
    return keypair, did, Signer(private_key=keypair.private_key_jwk, did=did)


@pytest.fixture
def own(monkeypatch):
    keypair, did, signer = _did_key_identity()
    monkeypatch.setenv("VOUCH_DID", did)
    monkeypatch.setenv("VOUCH_KEY", keypair.private_key_jwk)
    # These tests check fixed moments, so the operator allows a caller's time.
    monkeypatch.setattr(notary, "_ALLOW_CALLER_TIME", True)
    notary._use_policy(None)
    reset_default_signer()
    yield keypair, did, signer
    notary._policy_cache.clear()
    reset_default_signer()


class _Host:
    def __init__(self, body=None, error=None):
        self.body, self.error, self.fetched = body, error, []

    def __call__(self, url, validate=None, **kwargs):
        self.fetched.append(url)
        if self.error is not None:
            raise self.error
        return copy.deepcopy(self.body)


def _list(signer, did, bits=(7,)):
    lst = sl.StatusList(status_list_id=URL)
    for b in bits:
        lst.revoke(b)
    doc = sl.build_status_list_credential(issuer_did=did, status_list=lst)
    doc["proof"] = data_integrity.build_proof(
        doc, signer._raw_priv, signer.verification_method_id()
    )
    return doc


def _cred(signer, index):
    entry = sl.build_status_list_entry(status_list_credential=URL, status_list_index=index)
    return signer.sign(
        action="read", target="files", resource="reports/q3.txt", credential_status=entry
    )


def test_revoked_and_active(own, monkeypatch):
    _, did, signer = own
    host = _Host(_list(signer, did))
    monkeypatch.setattr(sl, "_default_fetch", host)
    assert notary.check_revocation(json.dumps(_cred(signer, 7))) == "REVOKED"
    assert notary.check_revocation(json.dumps(_cred(signer, 5))) == "ACTIVE"


def test_untrusted_issuer_is_not_fetched(own, monkeypatch):
    _, stranger_did, stranger = _did_key_identity()
    host = _Host(_list(stranger, stranger_did, bits=()))
    monkeypatch.setattr(sl, "_default_fetch", host)
    out = notary.check_revocation(json.dumps(_cred(stranger, 5)))
    assert out.startswith("UNTRUSTED ISSUER")
    assert host.fetched == []


def test_trusted_issuers_env_admits_another_issuer(own, monkeypatch):
    _, other_did, other = _did_key_identity()
    notary._amend_policy(trust={"issuers": other_did})
    monkeypatch.setattr(sl, "_default_fetch", _Host(_list(other, other_did)))
    assert notary.check_revocation(json.dumps(_cred(other, 7))) == "REVOKED"


def test_unsigned_clear_list_is_unavailable_not_active(own, monkeypatch):
    _, did, signer = own
    unsigned = _list(signer, did, bits=())
    del unsigned["proof"]
    monkeypatch.setattr(sl, "_default_fetch", _Host(unsigned))
    assert notary.check_revocation(json.dumps(_cred(signer, 7))).startswith("UNAVAILABLE")


def test_fetch_error_is_not_echoed(own, monkeypatch):
    _, _, signer = own
    monkeypatch.setattr(sl, "_default_fetch", _Host(error=RuntimeError("secret internal body")))
    out = notary.check_revocation(json.dumps(_cred(signer, 7)))
    assert out.startswith("UNAVAILABLE") and "secret" not in out


def test_tampered_credential_is_invalid(own, monkeypatch):
    _, did, signer = own
    monkeypatch.setattr(sl, "_default_fetch", _Host(_list(signer, did, bits=())))
    cred = _cred(signer, 5)
    cred["credentialSubject"]["intent"]["action"] = "delete"
    assert notary.check_revocation(json.dumps(cred)).startswith("INVALID")


def test_a_grant_is_checked_as_a_grant(own, monkeypatch):
    """One that lasts a month and names no target is no call, and is active."""
    _, did, signer = own
    monkeypatch.setattr(sl, "_default_fetch", _Host(_list(signer, did)))
    for index, answer in ((5, "ACTIVE"), (7, "REVOKED")):
        entry = sl.build_status_list_entry(status_list_credential=URL, status_list_index=index)
        intent = {"action": "read", "resource": "reports", "delegatee": "did:web:agent.example"}
        grant = signer.sign(intent, valid_seconds=30 * 86400, credential_status=entry)
        assert notary.check_revocation(json.dumps(grant)) == answer
    grant["credentialSubject"]["intent"]["resource"] = "all"
    assert notary.check_revocation(json.dumps(grant)).startswith("INVALID")
    # As a call, such a long one is refused, and the answer says so.
    long = signer.sign(
        {"action": "read", "target": "files", "resource": "r"},
        valid_seconds=30 * 86400,
        credential_status=entry,
    )
    assert "maxLifetime" in notary.check_revocation(json.dumps(long))


def test_not_revocable_and_bad_json(own):
    _, _, signer = own
    plain = signer.sign(action="read", target="files", resource="reports/q3.txt")
    assert notary.check_revocation(json.dumps(plain)).startswith("NOT REVOCABLE")
    assert notary.check_revocation("{not json").startswith("Error")


# ---------------------------------------------------------------------------
# check_intent_freshness
# ---------------------------------------------------------------------------

T = lambda h, m, s=0: datetime(2026, 8, 2, h, m, s, tzinfo=timezone.utc)  # noqa: E731
INTENT = {"action": "transfer", "target": "treasury", "resource": "https://bank.example/tx"}


def _reasoned(agent, escrow_signer, deposited, exec_at):
    anchor = reasoning.evidence_anchor("ticket", "urn:t:1", evidence=b"ticket")
    just = reasoning.build_justification(INTENT, [anchor], commitment_level=3)
    receipt = reasoning.build_escrow_receipt(
        escrow_signer,
        agent_did=agent.get_did(),
        committed_digest=reasoning.justification_digest(just),
        deposited_at=deposited,
    )
    return reasoning.sign_reasoned_action(
        agent, intent=INTENT, justification=just, escrow_receipt=receipt, valid_from=exec_at
    )


def test_intent_freshness_checks_signature_and_escrow(own):
    _, _, agent = own
    escrow_kp, _, escrow_signer = _did_key_identity()
    # The escrow must be a party the policy pins.
    notary._amend_policy(
        trust={"keys": {escrow_signer.did: escrow_signer.get_public_key_multikey()}}
    )
    cred = _reasoned(agent, escrow_signer, T(10, 0, 10), T(10, 0, 20))
    kwargs = dict(last_pulse="2026-08-02T10:00:00Z", now_iso="2026-08-02T10:00:20Z")
    ok = notary.check_intent_freshness(
        json.dumps(cred), escrow_public_key=escrow_kp.public_key_jwk, **kwargs
    )
    assert ok.startswith("FRESH")
    assert notary.check_intent_freshness(json.dumps(cred), **kwargs).startswith("REJECTED")
    tampered = copy.deepcopy(cred)
    tampered["credentialSubject"]["intent"]["action"] = "drain"
    out = notary.check_intent_freshness(
        json.dumps(tampered), escrow_public_key=escrow_kp.public_key_jwk, **kwargs
    )
    assert out == "REJECTED (tier=high): invalid_proof"


def test_intent_freshness_of_an_agent_that_was_revoked(own, tmp_path):
    """By its DID, and by the grant it acts under."""
    _, _, agent = own
    escrow_kp, _, escrow_signer = _did_key_identity()
    trust = {"keys": {escrow_signer.did: escrow_signer.get_public_key_multikey()}}
    cred = _reasoned(agent, escrow_signer, T(10, 0, 10), T(10, 0, 20))
    listed = tmp_path / "revoked.json"

    def answer():
        notary._amend_policy(trust=trust, checks={"revokedList": str(listed)})
        return notary.check_intent_freshness(
            json.dumps(cred),
            escrow_public_key=escrow_kp.public_key_jwk,
            last_pulse="2026-08-02T10:00:00Z",
            now_iso="2026-08-02T10:00:20Z",
        )

    listed.write_text('{"version": 1, "revoked": []}')
    listed.chmod(0o600)
    assert answer().startswith("FRESH")
    listed.write_text(json.dumps({"version": 1, "revoked": [{"did": agent.did}]}))
    assert answer().startswith("REJECTED: this server revoked the agent")
    listed.write_text("x")
    assert answer().startswith("REJECTED") and "revoked" in answer()


def test_intent_freshness_stale_and_strict_times(own):
    _, _, agent = own
    escrow_kp, _, escrow_signer = _did_key_identity()
    # The escrow must be a party the policy pins.
    notary._amend_policy(
        trust={"keys": {escrow_signer.did: escrow_signer.get_public_key_multikey()}}
    )
    cred = _reasoned(agent, escrow_signer, T(9, 59, 50), T(10, 0, 20))
    out = notary.check_intent_freshness(
        json.dumps(cred),
        last_pulse="2026-08-02T10:00:00Z",
        escrow_public_key=escrow_kp.public_key_jwk,
        now_iso="2026-08-02T10:00:20Z",
    )
    assert out.startswith("STALE (tier=high): intent_seal_stale")
    bad = notary.check_intent_freshness(
        json.dumps(cred), last_pulse="2026-08-02T10:00:00Z", now_iso="2026-08-02 10:00:20Z"
    )
    assert bad.startswith("Error")


def test_intent_freshness_does_not_fetch_for_untrusted_did_web(own, monkeypatch):
    calls = []
    from vouch.did import web as did_web

    monkeypatch.setattr(did_web, "resolve_did_web_sync", lambda *a, **k: calls.append(a))
    cred = {
        "issuer": "did:web:stranger.example",
        "proof": {"verificationMethod": "did:web:stranger.example#k"},
        "type": ["VerifiableCredential", "ReasonedActionCredential"],
    }
    out = notary.check_intent_freshness(json.dumps(cred), last_pulse="2026-08-02T10:00:00Z")
    assert out.startswith("UNTRUSTED ISSUER") and calls == []


def test_evaluate_freshness_now_is_strict(own):
    assert notary.evaluate_freshness(tier="routine", now_iso="2026-01-01 00:00:00Z").startswith(
        "Error"
    )
    _, did, signer = own
    lst = sl.StatusList(status_list_id=URL)
    doc = sl.build_status_list_credential(
        issuer_did=did,
        status_list=lst,
        valid_from=datetime(2026, 1, 1, tzinfo=timezone.utc),
    )
    doc["proof"] = data_integrity.build_proof(
        doc,
        signer._raw_priv,
        signer.verification_method_id(),
        created=datetime(2026, 1, 1, tzinfo=timezone.utc),
    )
    out = notary.evaluate_freshness(
        tier="critical", snapshot_json=json.dumps(doc), now_iso="2026-01-01T00:30:00Z"
    )
    assert out.startswith("ALLOW"), out
    future = notary.evaluate_freshness(
        tier="critical", snapshot_json=json.dumps(doc), now_iso="2025-12-31T00:00:00Z"
    )
    assert future.startswith("DENY")
    unsigned = {"validFrom": "2026-01-01T00:00:00Z", "issuer": did}
    assert notary.evaluate_freshness(
        tier="critical", snapshot_json=json.dumps(unsigned), now_iso="2026-01-01T00:30:00Z"
    ).startswith("DENY")


def test_delegate_docstring_states_what_reputation_score_is():
    import inspect

    source = inspect.getsource(notary)
    start = source.index("def delegate(")
    doc = source[start : source.index("@mcp.tool()", start)]
    assert "minimum reputation" not in doc
    assert "states about itself" in doc


# ---------------------------------------------------------------------------
# Round 2: signed snapshots, trust before fetching in verify, deep JSON
# ---------------------------------------------------------------------------


def _snapshot(signer, did, signed=True):
    from datetime import datetime, timezone

    lst = sl.StatusList(status_list_id=URL)
    now = datetime.now(timezone.utc).replace(microsecond=0)
    doc = sl.build_status_list_credential(issuer_did=did, status_list=lst, valid_from=now)
    if signed:
        doc["proof"] = data_integrity.build_proof(
            doc, signer._raw_priv, signer.verification_method_id(), created=now
        )
    return doc


def test_evaluate_freshness_uses_only_a_signed_trusted_snapshot(own):
    _, did, signer = own
    good = notary.evaluate_freshness(
        tier="critical", snapshot_json=json.dumps(_snapshot(signer, did))
    )
    assert good.startswith("ALLOW")
    unsigned = notary.evaluate_freshness(
        tier="critical", snapshot_json=json.dumps(_snapshot(signer, did, signed=False))
    )
    assert unsigned.startswith("DENY") and "not signed" in unsigned
    _, other_did, other = _did_key_identity()
    stranger = notary.evaluate_freshness(
        tier="critical", snapshot_json=json.dumps(_snapshot(other, other_did))
    )
    assert stranger.startswith("DENY") and "not trusted" in stranger
    tampered = _snapshot(signer, did)
    tampered["validFrom"] = tampered["validUntil"]
    assert notary.evaluate_freshness(
        tier="critical", snapshot_json=json.dumps(tampered)
    ).startswith("DENY")


def test_verify_fetches_nothing_for_an_untrusted_issuer(own, monkeypatch):
    from vouch.did import web as did_web

    calls = []
    monkeypatch.setattr(did_web, "resolve_did_web_sync", lambda *a, **k: calls.append(a))
    monkeypatch.setattr(sl, "_default_fetch", lambda *a, **k: calls.append(a))
    stranger = {
        "@context": ["https://www.w3.org/ns/credentials/v2"],
        "type": ["VerifiableCredential"],
        "issuer": "did:web:stranger.example",
        "credentialSubject": {},
        "proof": {"verificationMethod": "did:web:stranger.example#k"},
    }
    out = notary.verify(json.dumps(stranger))
    assert out.startswith("UNTRUSTED ISSUER")
    _, other_did, other = _did_key_identity()
    with_status = _cred(other, 5)
    out = notary.verify(json.dumps(with_status), public_key=other.get_public_key_multikey())
    assert out.startswith("UNTRUSTED ISSUER")
    assert calls == []


def test_verify_still_checks_a_trusted_issuers_credential(own, monkeypatch):
    _, did, signer = own
    monkeypatch.setattr(sl, "_default_fetch", lambda url, validate=None, **kw: _list(signer, did))
    out = notary.verify(json.dumps(_cred(signer, 5)))
    assert out.startswith("VERIFIED"), out
    revoked = notary.verify(json.dumps(_cred(signer, 7)))
    assert revoked.startswith("REJECTED")


def test_deeply_nested_json_is_refused_cleanly(own):
    deep = "[" * 5000 + "]" * 5000
    assert notary.verify(deep).startswith("REJECTED")
    assert notary.check_revocation(deep).startswith("Error")
    assert notary.evaluate_freshness(tier="routine", snapshot_json=deep).startswith("Error")
    assert notary.check_intent_freshness(deep, last_pulse="2026-08-02T10:00:00Z").startswith(
        "Error"
    )


def test_verify_tool_is_single_use_and_says_so(own):
    import inspect

    _, _, signer = own
    cred = json.dumps(signer.sign(action="read", target="files", resource="reports/q3.txt"))
    assert notary.verify(cred).startswith("VERIFIED")
    assert notary.verify(cred) == "REJECTED: this credential was already used"
    source = inspect.getsource(notary)
    start = source.index("def verify(")
    doc = " ".join(source[start : source.index("@mcp.tool()", start)].split())
    assert "short-lived credential (valid 12 hours or less) verifies once per server" in doc


def test_freshness_tools_ignore_a_caller_time_in_the_past(own, monkeypatch):
    monkeypatch.setattr(notary, "_ALLOW_CALLER_TIME", False)
    _, did, signer = own
    out = notary.evaluate_freshness(tier="routine", now_iso="2026-01-01T00:30:00Z")
    assert "now_iso was ignored" in out
    escrow_kp, _, escrow_signer = _did_key_identity()
    # The escrow must be a party the policy pins.
    notary._amend_policy(
        trust={"keys": {escrow_signer.did: escrow_signer.get_public_key_multikey()}}
    )
    cred = _reasoned(signer, escrow_signer, T(10, 0, 10), T(10, 0, 20))
    out = notary.check_intent_freshness(
        json.dumps(cred),
        last_pulse="2026-08-02T10:00:00Z",
        escrow_public_key=escrow_kp.public_key_jwk,
        now_iso="2026-08-02T10:00:20Z",
    )
    # At this server's clock the seal is months old: never FRESH.
    assert not out.startswith("FRESH")
    assert "now_iso was ignored" in out
