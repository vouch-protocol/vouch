"""Voucher checks that must hold: leaving the voucher out never gets past a
verifier that asks for one; a voucher signed with the agent's own key is
self-issued whatever DID it names; voucher verifiers keep clock skew in
0..120; and an out-of-range voucher epoch is a refusal, not an exception."""

from __future__ import annotations

import base64
import json
from datetime import timedelta, datetime, timezone

import pytest

from vouch import Signer, generate_identity
from vouch.crypto import data_integrity, multikey
from vouch.status.list import CONSEQUENCE_CRITICAL, CONSEQUENCE_SENSITIVE
from vouch.timefmt import ProtocolTimeError
from _agent_call import agent_call as verify_agent_call  # noqa: E402
from vouch.heartbeat.voucher import verify_session_voucher, verify_session_voucher_quorum
from vouch.credential import build_session_voucher, sign_session_voucher

T0 = datetime(2026, 12, 2, 6, 0, 0, tzinfo=timezone.utc)
AT = T0 + timedelta(seconds=5)


def did_key_signer() -> Signer:
    kp = generate_identity()
    raw = base64.urlsafe_b64decode(json.loads(kp.public_key_jwk)["x"] + "==")
    return Signer(
        private_key=kp.private_key_jwk, did="did:key:" + multikey.encode_ed25519_public(raw)
    )


def same_key_as_web_and_did_key():
    """One key, under a did:web name and under its did:key name."""
    kp = generate_identity()
    raw = base64.urlsafe_b64decode(json.loads(kp.public_key_jwk)["x"] + "==")
    key = multikey.encode_ed25519_public(raw)
    web = Signer(private_key=kp.private_key_jwk, did="did:web:agent.example")
    alias = Signer(private_key=kp.private_key_jwk, did="did:key:" + key)
    return web, alias, key


def voucher(subject, issuers, **kw):
    fields = dict(
        decay_lambda=0.0,
        initial_trust=1.0,
        max_ttl_seconds=60,
        scope=["agent_actions"],
        valid_seconds=120,
        issued_at=T0,
    )
    fields.update(kw)
    return build_session_voucher(subject_did=subject, validator_dids=issuers, **fields)


def signed(v, signer):
    body = {k: x for k, x in v.items() if k != "proof"}
    body["proof"] = data_integrity.build_proof(
        body, signer._raw_priv, signer.verification_method_id(), created=T0
    )
    return body


def credential(agent):
    return agent.sign(action="read", target="t", resource="https://x.example/r", valid_from=T0)


# ---------------------------------------------------------------------------
# N3: a verifier that asks for a voucher refuses a call without one
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "asks",
    [
        "expected_validators",
        "expected_and_threshold",
        "voucher_public_key",
        "trust_threshold",
    ],
)
def test_no_voucher_is_refused_when_one_is_asked_for(asks):
    agent, a, b = did_key_signer(), did_key_signer(), did_key_signer()
    kw = {
        "expected_validators": dict(expected_validators=[a.did, b.did]),
        "expected_and_threshold": dict(expected_validators=[a.did, b.did], voucher_threshold=2),
        "voucher_public_key": dict(voucher_public_key=a.did),
        "trust_threshold": dict(trust_threshold=0.9),
    }[asks]
    verdict = verify_agent_call(
        credential(agent), session_voucher=None, at_time=AT, replay_store=False, **kw
    )
    assert not verdict.ok
    assert verdict.voucher_ok is False
    assert "voucher_missing" in verdict.reasons


def test_no_voucher_still_fine_when_none_is_asked_for():
    agent = did_key_signer()
    verdict = verify_agent_call(credential(agent), at_time=AT, replay_store=False)
    assert verdict.ok and verdict.voucher_ok is None


def test_no_voucher_on_a_sensitive_tier_names_the_missing_voucher():
    agent, a = did_key_signer(), did_key_signer()
    verdict = verify_agent_call(
        credential(agent),
        expected_validators=[a.did],
        consequence=CONSEQUENCE_SENSITIVE,
        last_seen_authority_epoch=6,
        at_time=AT,
        replay_store=False,
    )
    assert not verdict.ok and "voucher_missing" in verdict.reasons


def test_bad_quorum_settings_raise_even_without_a_voucher():
    agent, a = did_key_signer(), did_key_signer()
    with pytest.raises(ValueError):
        verify_agent_call(
            credential(agent),
            expected_validators=[a.did],
            voucher_threshold=2,
            at_time=AT,
            replay_store=False,
        )


# ---------------------------------------------------------------------------
# N6: self-issued by key, not by DID string
# ---------------------------------------------------------------------------


def test_agent_signing_its_own_voucher_under_a_did_key_alias_is_refused():
    web, alias, key = same_key_as_web_and_did_key()
    cred = web.sign(
        action="transfer",
        target="vendor-1",
        resource="https://bank.example.com/t",
        valid_from=T0 + timedelta(days=29),
    )
    v = signed(voucher(web.did, [alias.did], valid_seconds=30 * 86400, authority_epoch=999), alias)
    verdict = verify_agent_call(
        cred,
        public_key=key,
        session_voucher=v,
        voucher_public_key=key,
        consequence=CONSEQUENCE_SENSITIVE,
        last_seen_authority_epoch=6,
        at_time=T0 + timedelta(days=29),
        replay_store=False,
    )
    assert not verdict.ok
    assert "voucher_self_issued" in verdict.reasons


def test_agent_alias_cannot_count_toward_a_quorum():
    web, alias, key = same_key_as_web_and_did_key()
    a = did_key_signer()
    v = voucher(web.did, [alias.did, a.did])
    v = sign_session_voucher(sign_session_voucher(v, alias, co_sign=True), a, co_sign=True)
    cred = web.sign(action="read", target="t", resource="https://x.example/r", valid_from=T0)
    verdict = verify_agent_call(
        cred,
        public_key=key,
        session_voucher=v,
        expected_validators=[alias.did, a.did],
        voucher_threshold=2,
        at_time=AT,
        replay_store=False,
    )
    assert not verdict.ok and "voucher_self_issued" in verdict.reasons


def test_did_key_subject_signing_under_another_name_is_self_issued():
    kp = generate_identity()
    raw = base64.urlsafe_b64decode(json.loads(kp.public_key_jwk)["x"] + "==")
    key = multikey.encode_ed25519_public(raw)
    as_web = Signer(private_key=kp.private_key_jwk, did="did:web:validator.example")
    v = signed(voucher("did:key:" + key, [as_web.did]), as_web)
    assert verify_session_voucher(v, key, at_time=AT) == (False, "voucher_self_issued")
    assert verify_session_voucher_quorum(v, {as_web.did: key}, 1, at_time=AT) == (
        False,
        "voucher_self_issued",
    )


def test_subject_public_key_is_compared_by_bytes():
    web, alias, key = same_key_as_web_and_did_key()
    v = signed(voucher(web.did, [alias.did]), alias)
    assert verify_session_voucher(v, key, at_time=AT) == (True, "voucher_ok")
    assert verify_session_voucher(
        v, key, at_time=AT, subject_public_key=web.get_public_key_jwk()
    ) == (
        False,
        "voucher_self_issued",
    )
    with pytest.raises(ValueError):
        verify_session_voucher(v, key, at_time=AT, subject_public_key="not a key")
    # A real separate validator still passes.
    other = did_key_signer()
    ok = signed(voucher(web.did, [other.did]), other)
    assert verify_session_voucher(ok, other.did, at_time=AT, subject_public_key=key) == (
        True,
        "voucher_ok",
    )


def test_mcp_check_trust_refuses_the_servers_own_key_under_another_name(monkeypatch):
    pytest.importorskip("mcp", reason="MCP SDK not installed")
    from vouch.autosign import reset_default_signer
    from vouch.servers import mcp_signer as notary

    kp = generate_identity()
    raw = base64.urlsafe_b64decode(json.loads(kp.public_key_jwk)["x"] + "==")
    key = multikey.encode_ed25519_public(raw)
    monkeypatch.setenv("VOUCH_DID", "did:web:agent.example")
    monkeypatch.setenv("VOUCH_KEY", kp.private_key_jwk)
    reset_default_signer()
    try:
        alias = Signer(private_key=kp.private_key_jwk, did="did:key:" + key)
        now = datetime.now(timezone.utc).replace(microsecond=0)
        v = build_session_voucher(
            subject_did="did:web:agent.example",
            validator_dids=[alias.did],
            decay_lambda=0.0,
            initial_trust=1.0,
            max_ttl_seconds=60,
            scope=["x"],
            valid_seconds=3600,
            issued_at=now,
        )
        v = sign_session_voucher(v, alias)
        out = notary.check_trust(json.dumps(v), threshold=0.5, validator_public_key=key)
        assert out.startswith("DENY") and "voucher_self_issued" in out
        # A voucher from a separate validator still passes.
        other = did_key_signer()
        fine = sign_session_voucher(
            build_session_voucher(
                subject_did="did:web:agent.example",
                validator_dids=[other.did],
                decay_lambda=0.0,
                initial_trust=1.0,
                max_ttl_seconds=60,
                scope=["x"],
                valid_seconds=3600,
                issued_at=now,
            ),
            other,
        )
        out = notary.check_trust(
            json.dumps(fine), threshold=0.5, validator_public_key=other.get_public_key_multikey()
        )
        assert out.startswith("ALLOW"), out
    finally:
        reset_default_signer()


# ---------------------------------------------------------------------------
# N8: clock skew 0..120 on both voucher verifiers
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("skew", [10**9, -1, 121, 30.5, True, float("inf")])
def test_voucher_verifiers_refuse_an_out_of_range_skew(skew):
    agent, val = did_key_signer(), did_key_signer()
    v = sign_session_voucher(voucher(agent.did, [val.did]), val)
    later = T0 + timedelta(days=365)
    with pytest.raises(ProtocolTimeError):
        verify_session_voucher(v, val.did, at_time=later, clock_skew_seconds=skew)
    with pytest.raises(ProtocolTimeError):
        verify_session_voucher_quorum(v, [val.did], 1, at_time=later, clock_skew_seconds=skew)


def test_voucher_verifiers_take_the_full_allowed_skew():
    agent, val = did_key_signer(), did_key_signer()
    v = sign_session_voucher(voucher(agent.did, [val.did]), val)
    edge = T0 + timedelta(seconds=120 + 120)
    assert verify_session_voucher(v, val.did, at_time=edge, clock_skew_seconds=120)[0]
    assert verify_session_voucher_quorum(v, [val.did], 1, at_time=edge, clock_skew_seconds=120)[0]
    assert verify_session_voucher(v, val.did, at_time=edge, clock_skew_seconds=0) == (
        False,
        "voucher_expired",
    )


# ---------------------------------------------------------------------------
# N9: an out-of-range voucher epoch is a refusal
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("bad", [2**53, -1, True, 6.0, "6"])
@pytest.mark.parametrize("tier", [CONSEQUENCE_SENSITIVE, CONSEQUENCE_CRITICAL])
def test_out_of_range_voucher_epoch_is_refused_not_raised(bad, tier):
    agent, val = did_key_signer(), did_key_signer()
    v = sign_session_voucher(voucher(agent.did, [val.did], authority_epoch=6), val)
    verdict = verify_agent_call(
        credential(agent),
        session_voucher=v,
        voucher_public_key=val.did,
        consequence=tier,
        last_seen_authority_epoch=6,
        voucher_authority_epoch=bad,
        live_cosign_ok=True,
        at_time=AT,
        replay_store=False,
    )
    assert not verdict.ok
    assert verdict.authority_ok is False
    assert verdict.authority_reason.startswith("authority_epoch_unknown")


def test_out_of_range_last_seen_epoch_is_refused():
    """The guard never raises: a last-seen epoch the host recorded wrongly
    fails the call closed."""
    agent, val = did_key_signer(), did_key_signer()
    v = sign_session_voucher(voucher(agent.did, [val.did], authority_epoch=6), val)
    verdict = verify_agent_call(
        credential(agent),
        session_voucher=v,
        voucher_public_key=val.did,
        consequence=CONSEQUENCE_SENSITIVE,
        last_seen_authority_epoch=True,
        at_time=AT,
        replay_store=False,
    )
    assert verdict.ok is False and verdict.decision.reason == "authority not fresh"
