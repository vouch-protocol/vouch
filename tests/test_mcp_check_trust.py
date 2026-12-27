"""The vouch-mcp `check_trust` tool only allows authentic, unexpired live passes."""

from __future__ import annotations

import base64
import json
from datetime import datetime, timedelta, timezone

import pytest

pytest.importorskip("mcp", reason="MCP SDK not installed")

from vouch import Signer
from vouch.crypto import multikey
from vouch.autosign import reset_default_signer  # noqa: E402
from vouch.servers import mcp_signer as notary
from vouch.keys import generate_identity  # noqa: E402
from vouch.credential import build_live_pass, sign_live_pass  # noqa: E402


def _did_key_identity():
    keypair = generate_identity()
    raw = base64.urlsafe_b64decode(json.loads(keypair.public_key_jwk)["x"] + "==")
    did = "did:key:" + multikey.encode_ed25519_public(raw)
    return keypair, did


@pytest.fixture
def notary_env(monkeypatch, tmp_path):
    keypair, did = _did_key_identity()
    monkeypatch.setenv("VOUCH_DID", did)
    monkeypatch.setenv("VOUCH_KEY", keypair.private_key_jwk)
    # These tests check fixed moments, so the operator allows a caller's time.
    monkeypatch.setattr(notary, "_ALLOW_CALLER_TIME", True)
    # create_session signs only what the rules allow this server's DID.
    rules = tmp_path / "rules.json"
    allow = [{"action": "create_session", "target": "session", "resource": "**"}]
    rules.write_text(json.dumps({"version": 1, "rules": [{"did": did, "allow": allow}]}))
    notary._use_policy(str(rules))
    reset_default_signer()
    yield Signer(private_key=keypair.private_key_jwk, did=did)
    reset_default_signer()
    notary._policy_cache.clear()


def _iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def test_fresh_live_pass_from_this_server_is_allowed(notary_env):
    live_pass = notary.create_session("calendar", valid_seconds=3600)
    assert notary.check_trust(live_pass, threshold=0.5).startswith("ALLOW")


def test_a_live_pass_made_on_the_word_of_a_stopped_authority_is_denied(notary_env, tmp_path):
    agent, vitals, boss = _did_key_identity()[1], *(_did_key_identity() for _ in range(2))
    signer = Signer(private_key=vitals[0].private_key_jwk, did=vitals[1])
    live_pass = sign_live_pass(
        build_live_pass(
            subject_did=agent,
            vitals_dids=[vitals[1]],
            decay_lambda=0.001,
            initial_trust=1.0,
            max_ttl_seconds=3600,
            scope=["calendar"],
            valid_seconds=300,
            authority={
                "digest": "uEiA" + "A" * 43,
                "epoch": 5,
                "status": "active",
                "issuer": boss[1],
                "valid_until": datetime.now(timezone.utc) + timedelta(seconds=300),
            },
        ),
        signer,
    )
    stopped = tmp_path / "vouch-revoked.json"

    def answer(*dids):
        entries = [{"did": did} for did in dids]
        stopped.write_text(json.dumps({"version": 1, "revoked": entries}))
        stopped.chmod(0o600)
        key = signer.get_public_key_multikey()
        return notary.check_trust(json.dumps(live_pass), vitals_public_key=key)

    assert answer().startswith("ALLOW") and answer(_did_key_identity()[1]).startswith("ALLOW")
    for did in (boss[1], vitals[1], agent):
        assert answer(did).startswith("DENY") and "revoked" in answer(did)


def test_expired_live_pass_is_denied_even_with_almost_no_decay(notary_env):
    # A tiny decay_lambda keeps trust near 1.0; only validUntil can stop it.
    live_pass = notary.create_session("calendar", valid_seconds=60, decay_lambda=1e-9)
    issued = datetime.strptime(json.loads(live_pass)["validFrom"], "%Y-%m-%dT%H:%M:%SZ")
    later = _iso(issued.replace(tzinfo=timezone.utc) + timedelta(hours=1))
    out = notary.check_trust(live_pass, threshold=0.5, now_iso=later)
    assert out.startswith("DENY")
    assert "live_pass_expired" in out


def test_live_pass_signed_by_someone_else_is_denied(notary_env):
    other_kp, other_did = _did_key_identity()
    other = Signer(private_key=other_kp.private_key_jwk, did=other_did)
    live_pass = sign_live_pass(
        build_live_pass(
            subject_did=other_did,
            vitals_dids=[other_did],
            decay_lambda=0.0,
            initial_trust=1.0,
            max_ttl_seconds=3600,
            scope=["x"],
            valid_seconds=3600,
        ),
        other,
    )
    out = notary.check_trust(json.dumps(live_pass), threshold=0.5)
    assert out.startswith("DENY")
    assert "live_pass_signature_invalid" in out


def test_tampered_live_pass_is_denied(notary_env):
    live_pass = json.loads(notary.create_session("calendar", valid_seconds=3600, decay_lambda=0.5))
    live_pass["credentialSubject"]["decayLambda"] = 0.0
    out = notary.check_trust(json.dumps(live_pass), threshold=0.5)
    assert out.startswith("DENY")
    assert "live_pass_signature_invalid" in out


def test_a_caller_time_before_the_server_clock_is_ignored(notary_env, monkeypatch):
    # The model does not decide how old a live pass is: a time in the past makes
    # a decayed live pass look fresh, so this server's clock is used instead.
    monkeypatch.setattr(notary, "_ALLOW_CALLER_TIME", False)
    live_pass = notary.create_session("calendar", valid_seconds=60, decay_lambda=1.0)
    past = _iso(datetime.now(timezone.utc) - timedelta(seconds=30))
    out = notary.check_trust(live_pass, threshold=0.0, now_iso=past)
    assert "now_iso was ignored" in out and "--allow-caller-time" in out


def test_a_caller_time_far_ahead_of_the_server_clock_is_ignored(notary_env, monkeypatch):
    monkeypatch.setattr(notary, "_ALLOW_CALLER_TIME", False)
    live_pass = notary.create_session("calendar", valid_seconds=60, decay_lambda=1e-9)
    far = _iso(datetime.now(timezone.utc) + timedelta(hours=1))
    out = notary.check_trust(live_pass, threshold=0.5, now_iso=far)
    assert out.startswith("ALLOW") and "now_iso was ignored" in out


def test_a_caller_time_slightly_ahead_is_used_without_a_note(notary_env, monkeypatch):
    monkeypatch.setattr(notary, "_ALLOW_CALLER_TIME", False)
    live_pass = notary.create_session("calendar", valid_seconds=60, decay_lambda=1e-9)
    soon = _iso(datetime.now(timezone.utc) + timedelta(seconds=30))
    out = notary.check_trust(live_pass, threshold=0.5, now_iso=soon)
    assert out.startswith("ALLOW") and "note" not in out


def test_the_operator_can_allow_a_caller_time(notary_env):
    live_pass = notary.create_session("calendar", valid_seconds=60, decay_lambda=1.0)
    issued = json.loads(live_pass)["validFrom"]
    out = notary.check_trust(live_pass, threshold=0.9, now_iso=issued)
    assert out.startswith("ALLOW") and "note" not in out
