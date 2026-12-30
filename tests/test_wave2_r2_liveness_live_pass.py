"""Live pass checks that must hold: leaving the live pass out never gets past a
verifier that asks for one; a live pass signed with the agent's own key is
self-issued whatever DID it names; live pass verifiers keep clock skew in
0..120; and an out-of-range live pass epoch is a refusal, not an exception."""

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
from vouch.heartbeat.live_pass import verify_live_pass, verify_live_pass_quorum
from vouch.credential import build_live_pass, sign_live_pass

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


def live_pass(subject, issuers, **kw):
    fields = dict(
        decay_lambda=0.0,
        initial_trust=1.0,
        max_ttl_seconds=60,
        scope=["agent_actions"],
        valid_seconds=120,
        issued_at=T0,
    )
    fields.update(kw)
    return build_live_pass(subject_did=subject, vitals_dids=issuers, **fields)


def signed(v, signer):
    body = {k: x for k, x in v.items() if k != "proof"}
    body["proof"] = data_integrity.build_proof(
        body, signer._raw_priv, signer.verification_method_id(), created=T0
    )
    return body


def credential(agent):
    return agent.sign(action="read", target="t", resource="https://x.example/r", valid_from=T0)


# ---------------------------------------------------------------------------
# N3: a verifier that asks for a live pass refuses a call without one
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "asks",
    [
        "expected_vitals",
        "expected_and_threshold",
        "live_pass_public_key",
        "trust_threshold",
    ],
)
def test_no_live_pass_is_refused_when_one_is_asked_for(asks):
    agent, a, b = did_key_signer(), did_key_signer(), did_key_signer()
    kw = {
        "expected_vitals": dict(expected_vitals=[a.did, b.did]),
        "expected_and_threshold": dict(expected_vitals=[a.did, b.did], live_pass_threshold=2),
        "live_pass_public_key": dict(live_pass_public_key=a.did),
        "trust_threshold": dict(trust_threshold=0.9),
    }[asks]
    verdict = verify_agent_call(
        credential(agent), live_pass=None, at_time=AT, replay_store=False, **kw
    )
    assert not verdict.ok
    assert verdict.live_pass_ok is False
    assert "live_pass_missing" in verdict.reasons


def test_no_live_pass_still_fine_when_none_is_asked_for():
    agent = did_key_signer()
    verdict = verify_agent_call(credential(agent), at_time=AT, replay_store=False)
    assert verdict.ok and verdict.live_pass_ok is None


def test_no_live_pass_on_a_sensitive_tier_names_the_missing_live_pass():
    agent, a = did_key_signer(), did_key_signer()
    verdict = verify_agent_call(
        credential(agent),
        expected_vitals=[a.did],
        consequence=CONSEQUENCE_SENSITIVE,
        last_seen_authority_epoch=6,
        at_time=AT,
        replay_store=False,
    )
    assert not verdict.ok and "live_pass_missing" in verdict.reasons


def test_bad_quorum_settings_raise_even_without_a_live_pass():
    agent, a = did_key_signer(), did_key_signer()
    with pytest.raises(ValueError):
        verify_agent_call(
            credential(agent),
            expected_vitals=[a.did],
            live_pass_threshold=2,
            at_time=AT,
            replay_store=False,
        )


# ---------------------------------------------------------------------------
# N6: self-issued by key, not by DID string
# ---------------------------------------------------------------------------


def test_agent_signing_its_own_live_pass_under_a_did_key_alias_is_refused():
    web, alias, key = same_key_as_web_and_did_key()
    cred = web.sign(
        action="transfer",
        target="vendor-1",
        resource="https://bank.example.com/t",
        valid_from=T0 + timedelta(days=29),
    )
    v = signed(
        live_pass(web.did, [alias.did], valid_seconds=30 * 86400, authority_epoch=999), alias
    )
    verdict = verify_agent_call(
        cred,
        public_key=key,
        live_pass=v,
        live_pass_public_key=key,
        consequence=CONSEQUENCE_SENSITIVE,
        last_seen_authority_epoch=6,
        at_time=T0 + timedelta(days=29),
        replay_store=False,
    )
    assert not verdict.ok
    assert "live_pass_self_issued" in verdict.reasons


def test_agent_alias_cannot_count_toward_a_quorum():
    web, alias, key = same_key_as_web_and_did_key()
    a = did_key_signer()
    v = live_pass(web.did, [alias.did, a.did])
    v = sign_live_pass(sign_live_pass(v, alias, co_sign=True), a, co_sign=True)
    cred = web.sign(action="read", target="t", resource="https://x.example/r", valid_from=T0)
    verdict = verify_agent_call(
        cred,
        public_key=key,
        live_pass=v,
        expected_vitals=[alias.did, a.did],
        live_pass_threshold=2,
        at_time=AT,
        replay_store=False,
    )
    assert not verdict.ok and "live_pass_self_issued" in verdict.reasons


def test_did_key_subject_signing_under_another_name_is_self_issued():
    kp = generate_identity()
    raw = base64.urlsafe_b64decode(json.loads(kp.public_key_jwk)["x"] + "==")
    key = multikey.encode_ed25519_public(raw)
    as_web = Signer(private_key=kp.private_key_jwk, did="did:web:vitals.example")
    v = signed(live_pass("did:key:" + key, [as_web.did]), as_web)
    assert verify_live_pass(v, key, at_time=AT) == (False, "live_pass_self_issued")
    assert verify_live_pass_quorum(v, {as_web.did: key}, 1, at_time=AT) == (
        False,
        "live_pass_self_issued",
    )


def test_subject_public_key_is_compared_by_bytes():
    web, alias, key = same_key_as_web_and_did_key()
    v = signed(live_pass(web.did, [alias.did]), alias)
    assert verify_live_pass(v, key, at_time=AT) == (True, "live_pass_ok")
    assert verify_live_pass(v, key, at_time=AT, subject_public_key=web.get_public_key_jwk()) == (
        False,
        "live_pass_self_issued",
    )
    with pytest.raises(ValueError):
        verify_live_pass(v, key, at_time=AT, subject_public_key="not a key")
    # A real separate vitals service still passes.
    other = did_key_signer()
    ok = signed(live_pass(web.did, [other.did]), other)
    assert verify_live_pass(ok, other.did, at_time=AT, subject_public_key=key) == (
        True,
        "live_pass_ok",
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
        v = build_live_pass(
            subject_did="did:web:agent.example",
            vitals_dids=[alias.did],
            decay_lambda=0.0,
            initial_trust=1.0,
            max_ttl_seconds=60,
            scope=["x"],
            valid_seconds=3600,
            issued_at=now,
        )
        v = sign_live_pass(v, alias)
        out = notary.check_trust(json.dumps(v), threshold=0.5, vitals_public_key=key)
        assert out.startswith("DENY") and "live_pass_self_issued" in out
        # A live pass from a separate vitals service still passes.
        other = did_key_signer()
        fine = sign_live_pass(
            build_live_pass(
                subject_did="did:web:agent.example",
                vitals_dids=[other.did],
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
            json.dumps(fine), threshold=0.5, vitals_public_key=other.get_public_key_multikey()
        )
        assert out.startswith("ALLOW"), out
    finally:
        reset_default_signer()


# ---------------------------------------------------------------------------
# N8: clock skew 0..120 on both live pass verifiers
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("skew", [10**9, -1, 121, 30.5, True, float("inf")])
def test_live_pass_verifiers_refuse_an_out_of_range_skew(skew):
    agent, val = did_key_signer(), did_key_signer()
    v = sign_live_pass(live_pass(agent.did, [val.did]), val)
    later = T0 + timedelta(days=365)
    with pytest.raises(ProtocolTimeError):
        verify_live_pass(v, val.did, at_time=later, clock_skew_seconds=skew)
    with pytest.raises(ProtocolTimeError):
        verify_live_pass_quorum(v, [val.did], 1, at_time=later, clock_skew_seconds=skew)


def test_live_pass_verifiers_give_at_most_five_seconds_of_skew():
    """A skew of 0 to 120 is taken, but a live pass gets at most 5 seconds of
    it, so a stopped or offline vitals service is honoured for at most the
    pass's length plus 5 seconds."""
    agent, val = did_key_signer(), did_key_signer()
    v = sign_live_pass(live_pass(agent.did, [val.did]), val)
    for skew in (5, 30, 120):
        inside = T0 + timedelta(seconds=120 + 5)
        late = T0 + timedelta(seconds=120 + 6)
        assert verify_live_pass(v, val.did, at_time=inside, clock_skew_seconds=skew)[0]
        assert verify_live_pass_quorum(v, [val.did], 1, at_time=inside, clock_skew_seconds=skew)[0]
        assert verify_live_pass(v, val.did, at_time=late, clock_skew_seconds=skew) == (
            False,
            "live_pass_expired",
        )
        assert verify_live_pass_quorum(v, [val.did], 1, at_time=late, clock_skew_seconds=skew)[
            1
        ] == ("live_pass_expired")
    assert verify_live_pass(
        v, val.did, at_time=T0 + timedelta(seconds=121), clock_skew_seconds=0
    ) == (False, "live_pass_expired")


def test_a_live_pass_from_a_clock_more_than_five_seconds_ahead_is_not_yet_valid():
    """Keep the clocks within 5 seconds: a pass made by a vitals service whose
    clock runs 6 seconds ahead is refused as not yet valid, whatever the
    guard's skew; 5 seconds ahead is taken."""
    agent, val = did_key_signer(), did_key_signer()
    v = sign_live_pass(live_pass(agent.did, [val.did]), val)
    for skew in (5, 30, 120):
        assert verify_live_pass(
            v, val.did, at_time=T0 - timedelta(seconds=5), clock_skew_seconds=skew
        )[0]
        assert verify_live_pass(
            v, val.did, at_time=T0 - timedelta(seconds=6), clock_skew_seconds=skew
        ) == (False, "live_pass_not_yet_valid")
        assert verify_live_pass_quorum(
            v, [val.did], 1, at_time=T0 - timedelta(seconds=6), clock_skew_seconds=skew
        )[1] == ("live_pass_not_yet_valid")


# ---------------------------------------------------------------------------
# N9: an out-of-range live pass epoch is a refusal
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("bad", [2**53, -1, True, 6.0, "6"])
@pytest.mark.parametrize("tier", [CONSEQUENCE_SENSITIVE, CONSEQUENCE_CRITICAL])
def test_out_of_range_live_pass_epoch_is_refused_not_raised(bad, tier):
    agent, val = did_key_signer(), did_key_signer()
    v = sign_live_pass(live_pass(agent.did, [val.did], authority_epoch=6), val)
    verdict = verify_agent_call(
        credential(agent),
        live_pass=v,
        live_pass_public_key=val.did,
        consequence=tier,
        last_seen_authority_epoch=6,
        live_pass_authority_epoch=bad,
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
    v = sign_live_pass(live_pass(agent.did, [val.did], authority_epoch=6), val)
    verdict = verify_agent_call(
        credential(agent),
        live_pass=v,
        live_pass_public_key=val.did,
        consequence=CONSEQUENCE_SENSITIVE,
        last_seen_authority_epoch=True,
        at_time=AT,
        replay_store=False,
    )
    assert verdict.ok is False and verdict.decision.reason == "authority not fresh"
