"""LivePasses: M-of-N proofs, no self-vouching, a subject that must be
named, vitals service keys given as did:key, and epochs in the safe range."""

from __future__ import annotations

import base64
import copy
import json
from datetime import datetime, timedelta, timezone

import pytest

from vouch import Signer, generate_identity
from vouch.crypto import data_integrity, multikey
from vouch.status.list import CONSEQUENCE_SENSITIVE
from _agent_call import agent_call as verify_agent_call  # noqa: E402
from vouch.heartbeat.live_pass import (
    vitals_key_map,
    verify_live_pass,
    verify_live_pass_quorum,
)
from vouch.credential import build_live_pass, sign_live_pass

T0 = datetime(2026, 12, 2, 6, 0, 0, tzinfo=timezone.utc)
AT = T0 + timedelta(seconds=5)


def did_key_signer() -> Signer:
    kp = generate_identity()
    raw = base64.urlsafe_b64decode(json.loads(kp.public_key_jwk)["x"] + "==")
    return Signer(
        private_key=kp.private_key_jwk, did="did:key:" + multikey.encode_ed25519_public(raw)
    )


def live_pass_for(subject, issuers, **kw):
    params = dict(
        subject_did=subject,
        vitals_dids=list(issuers),
        decay_lambda=0.0,
        initial_trust=1.0,
        max_ttl_seconds=60,
        scope=["agent_actions"],
        valid_seconds=120,
        authority_epoch=6,
        issued_at=T0,
    )
    params.update(kw)
    return build_live_pass(**params)


@pytest.fixture
def team():
    return tuple(did_key_signer() for _ in range(4))  # agent, a, b, c


def _call(agent, live_pass, **kw):
    cred = agent.sign(
        action="transfer", target="vendor-1", resource="https://bank.example.com/t", valid_from=T0
    )
    return verify_agent_call(cred, live_pass=live_pass, at_time=AT, replay_store=False, **kw)


# ---------------------------------------------------------------------------
# M2: M-of-N live passes
# ---------------------------------------------------------------------------


def test_one_key_cannot_make_a_quorum_live_pass(team):
    agent, a, b, c = team
    v = sign_live_pass(live_pass_for(agent.did, [a.did, b.did, c.did]), a)
    keys = {a.did: a.did, b.did: b.did, c.did: c.did}
    ok, reason = verify_live_pass_quorum(v, keys, 2, at_time=AT)
    assert (ok, reason) == (False, "live_pass_quorum_not_met:1<2")
    r = _call(agent, v, expected_vitals=keys, live_pass_threshold=2)
    assert r.ok is False and "live_pass_quorum_not_met:1<2" in r.reasons


def test_co_signed_live_pass_meets_the_quorum(team):
    agent, a, b, c = team
    v = live_pass_for(agent.did, [a.did, b.did, c.did])
    v = sign_live_pass(v, a, co_sign=True)
    v = sign_live_pass(v, b, co_sign=True)
    assert isinstance(v["proof"], list) and len(v["proof"]) == 2
    keys = [a.did, b.did, c.did]
    assert verify_live_pass_quorum(v, keys, 2, at_time=AT) == (True, "live_pass_ok")
    assert verify_live_pass_quorum(v, keys, 3, at_time=AT)[0] is False
    r = _call(agent, v, expected_vitals=keys, live_pass_threshold=2)
    assert r.ok, r.reasons
    # With no threshold, every expected vitals service must have signed.
    assert _call(agent, v, expected_vitals=keys).ok is False


def test_signing_twice_never_counts_twice(team):
    agent, a, b, _ = team
    v = live_pass_for(agent.did, [a.did, b.did])
    v = sign_live_pass(v, a, co_sign=True)
    v = sign_live_pass(v, a, co_sign=True)
    proofs = v["proof"] if isinstance(v["proof"], list) else [v["proof"]]
    assert len(proofs) == 1
    assert verify_live_pass_quorum(v, [a.did, b.did], 2, at_time=AT)[0] is False


def test_sign_without_co_sign_still_replaces(team):
    agent, a, b, _ = team
    v = sign_live_pass(sign_live_pass(live_pass_for(agent.did, [a.did, b.did]), a), b)
    assert isinstance(v["proof"], dict)


def test_copies_signed_by_each_vitals_count(team):
    agent, a, b, c = team
    unsigned = live_pass_for(agent.did, [a.did, b.did, c.did])
    copies = [sign_live_pass(unsigned, a), sign_live_pass(unsigned, b)]
    keys = [a.did, b.did, c.did]
    assert verify_live_pass_quorum(copies, keys, 2, at_time=AT) == (True, "live_pass_ok")
    forged = dict(copies[1])
    forged["credentialSubject"] = dict(forged["credentialSubject"], initialTrust=0.5)
    assert verify_live_pass_quorum([copies[0], forged], keys, 2, at_time=AT) == (
        False,
        "live_pass_copies_differ",
    )


def test_a_proof_by_one_vitals_under_another_name_does_not_count(team):
    agent, a, b, _ = team
    v = live_pass_for(agent.did, [a.did, b.did])
    unsigned = dict(v)
    # A signs, but labels its proof as B's.
    proof = data_integrity.build_proof(unsigned, a._raw_priv, b.did + "#" + b.did.split(":")[-1])
    v = dict(unsigned, proof=[sign_live_pass(unsigned, a)["proof"], proof])
    assert verify_live_pass_quorum(v, [a.did, b.did], 2, at_time=AT)[0] is False


def test_one_key_under_two_names_is_refused(team):
    agent, a, _, _ = team
    with pytest.raises(ValueError, match="share one key"):
        vitals_key_map({"did:web:x.example": a.did, "did:web:y.example": a.did})
    with pytest.raises(ValueError):
        verify_live_pass_quorum(live_pass_for(agent.did, [a.did]), [a.did], 2, at_time=AT)
    with pytest.raises(ValueError):
        vitals_key_map({a.did: did_key_signer().get_public_key_multikey()})


# ---------------------------------------------------------------------------
# L3: no self-vouching; expected vitals services
# ---------------------------------------------------------------------------


def test_a_self_issued_live_pass_is_refused(team):
    agent, _, _, _ = team
    v = sign_live_pass(
        live_pass_for(agent.did, [agent.did], valid_seconds=30 * 86400, authority_epoch=999),
        agent,
    )
    later = T0 + timedelta(days=29)
    ok, reason = verify_live_pass(v, agent.get_public_key_multikey(), at_time=later)
    assert (ok, reason) == (False, "live_pass_self_issued")
    cred = agent.sign(
        action="transfer",
        target="vendor-1",
        resource="https://bank.example.com/t",
        valid_from=later,
    )
    r = verify_agent_call(
        cred,
        live_pass=v,
        live_pass_public_key=agent.get_public_key_multikey(),
        consequence=CONSEQUENCE_SENSITIVE,
        last_seen_authority_epoch=6,
        at_time=later,
        replay_store=False,
    )
    assert r.ok is False and "live_pass_self_issued" in r.reasons
    assert verify_live_pass_quorum(v, [agent.did], 1, at_time=later) == (
        False,
        "live_pass_self_issued",
    )
    # Only a verifier that issued a live pass to itself may opt in.
    assert verify_live_pass(
        v, agent.get_public_key_multikey(), at_time=later, allow_self_issued=True
    )[0]


def test_expected_vitals_refuse_a_live_pass_from_anyone_else(team):
    agent, a, b, _ = team
    v = sign_live_pass(live_pass_for(agent.did, [b.did]), b)
    assert _call(agent, v, live_pass_public_key=b.did).ok
    r = _call(agent, v, expected_vitals=[a.did])
    assert r.ok is False and r.reasons[0].startswith(
        ("live_pass_quorum_not_met", "live_pass_signature_invalid")
    )
    assert _call(agent, v, expected_vitals={b.did: b.get_public_key_multikey()}).ok


def test_a_threshold_without_vitals_is_a_caller_error(team):
    agent, a, _, _ = team
    v = sign_live_pass(live_pass_for(agent.did, [a.did]), a)
    with pytest.raises(ValueError):
        _call(agent, v, live_pass_public_key=a.did, live_pass_threshold=1)


# ---------------------------------------------------------------------------
# F2: the vitals service key as a did:key string
# ---------------------------------------------------------------------------


def test_a_did_key_is_accepted_as_the_vitals_key(team):
    agent, a, b, _ = team
    v = sign_live_pass(live_pass_for(agent.did, [a.did]), a)
    assert verify_live_pass(v, a.did, at_time=AT) == (True, "live_pass_ok")
    assert verify_live_pass(v, a.did + "#" + a.did.split(":")[-1], at_time=AT)[0]
    assert _call(agent, v, live_pass_public_key=a.did).ok
    # A did:key binds the proof to that DID: another vitals service's DID fails.
    assert verify_live_pass(v, b.did, at_time=AT) == (False, "live_pass_signature_invalid")
    assert verify_live_pass(v, "did:key:zNotAKey", at_time=AT)[0] is False


# ---------------------------------------------------------------------------
# L7: a live pass that names no subject vouches for nobody
# ---------------------------------------------------------------------------


def test_a_live_pass_without_a_subject_id_fails_the_call(team):
    agent, a, _, _ = team
    unsigned = live_pass_for(agent.did, [a.did])
    del unsigned["credentialSubject"]["id"]
    v = sign_live_pass(unsigned, a)
    r = _call(agent, v, live_pass_public_key=a.did)
    assert r.ok is False and "live_pass_subject_missing" in r.reasons


def test_a_live_pass_for_another_agent_fails_the_call(team):
    agent, a, b, _ = team
    v = sign_live_pass(live_pass_for(b.did, [a.did]), a)
    r = _call(agent, v, live_pass_public_key=a.did)
    assert r.ok is False and "live_pass_subject_mismatch" in r.reasons


# ---------------------------------------------------------------------------
# Epochs in live_passes are whole numbers from 0 to 2^53 - 1
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("epoch", [2**53, 2**64, -1, True, 1.5])
def test_a_live_pass_epoch_out_of_range_is_malformed(team, epoch):
    agent, a, _, _ = team
    unsigned = live_pass_for(agent.did, [a.did])
    unsigned["credentialSubject"]["authorityEpoch"] = epoch
    if epoch == 2**64:
        # A whole number past 64 bits cannot be signed. Put it into a signed
        # live pass afterwards: the check still refuses it, without an exception.
        with pytest.raises(ValueError, match="outside the 64-bit range"):
            sign_live_pass(copy.deepcopy(unsigned), a)
        unsigned["credentialSubject"]["authorityEpoch"] = 7
        v = sign_live_pass(unsigned, a)
        v["credentialSubject"]["authorityEpoch"] = epoch
    else:
        v = sign_live_pass(unsigned, a)
    ok, reason = verify_live_pass(v, a.did, at_time=AT)
    # A whole number outside the 64-bit range does not read as JSON at all.
    expected = "live_pass_malformed:" + ("not plain JSON" if epoch == 2**64 else "authorityEpoch")
    assert ok is False and reason.startswith(expected)
    r = _call(
        agent,
        v,
        live_pass_public_key=a.did,
        consequence=CONSEQUENCE_SENSITIVE,
        last_seen_authority_epoch=6,
    )
    assert r.ok is False  # a refusal, never an exception


def test_building_a_live_pass_with_an_unsafe_epoch_is_refused(team):
    agent, a, _, _ = team
    with pytest.raises(ValueError):
        live_pass_for(agent.did, [a.did], authority_epoch=2**53)
