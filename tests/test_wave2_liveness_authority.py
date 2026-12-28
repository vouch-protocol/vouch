"""AuthorityState and live co-sign checks: malformed remote input is a refusal,
never an exception; the clock skew and the epochs keep to the ranges every
language binding takes."""

from __future__ import annotations

import base64
import copy
import json
from datetime import datetime, timedelta, timezone

import pytest

from vouch import Signer, generate_identity
from vouch.crypto import multikey
from vouch.status.authority import (
    MAX_AUTHORITY_EPOCH,
    AuthorityStateError,
    build_authority_state,
    build_live_authority_cosign,
    evaluate_authority_freshness,
    read_authority_epoch,
    sign_authority_state,
    verify_authority_state,
    verify_live_authority_cosign,
)
from vouch.crypto import data_integrity

T0 = datetime(2026, 12, 2, 6, 0, 0, tzinfo=timezone.utc)
AT = T0 + timedelta(seconds=5)


def did_key_signer() -> Signer:
    kp = generate_identity()
    raw = base64.urlsafe_b64decode(json.loads(kp.public_key_jwk)["x"] + "==")
    return Signer(
        private_key=kp.private_key_jwk, did="did:key:" + multikey.encode_ed25519_public(raw)
    )


@pytest.fixture
def authority():
    signer = did_key_signer()
    state = sign_authority_state(signer, 6, status="active", valid_from=T0, created=T0)
    return signer, state


def _resigned(signer, credential):
    unsigned = {k: v for k, v in credential.items() if k != "proof"}
    unsigned["proof"] = data_integrity.build_proof(
        {k: v for k, v in unsigned.items() if k != "proof"},
        signer._raw_priv,
        signer.verification_method_id(),
        created=T0,
    )
    return unsigned


# ---------------------------------------------------------------------------
# L4 / H3: malformed input is refused, never raised on
# ---------------------------------------------------------------------------


def test_deeply_nested_text_is_refused(authority):
    signer, _ = authority
    deep = "[" * 100_000 + "]" * 100_000
    assert verify_authority_state(deep, signer.get_public_key_multikey(), at_time=AT) == (
        False,
        None,
    )
    deep_object = '{"a":' * 100_000 + "1" + "}" * 100_000
    assert verify_authority_state(deep_object, signer.get_public_key_multikey(), at_time=AT) == (
        False,
        None,
    )


@pytest.mark.parametrize("type_value", [5, 1.5, True, False, {"x": 1}, [1, 2], ["A", 3], None])
def test_a_type_that_is_not_strings_is_refused(authority, type_value):
    signer, state = authority
    bad = copy.deepcopy(state)
    bad["type"] = type_value
    pk = signer.get_public_key_multikey()
    assert verify_authority_state(bad, pk, at_time=AT) == (False, None)
    assert verify_authority_state(json.dumps(bad), pk, at_time=AT) == (False, None)


def test_a_deeply_nested_credential_object_is_refused(authority):
    signer, state = authority
    bad = copy.deepcopy(state)
    nested: dict = {}
    cursor = nested
    for _ in range(5000):
        cursor["x"] = {}
        cursor = cursor["x"]
    bad["credentialSubject"] = dict(bad["credentialSubject"], extra=nested)
    assert verify_authority_state(bad, signer.get_public_key_multikey(), at_time=AT) == (
        False,
        None,
    )


@pytest.fixture
def cosign():
    signer = did_key_signer()
    signed = build_live_authority_cosign(
        authority_did=signer.did,
        authority_epoch=6,
        sign=lambda m: signer._raw_priv.sign(m),
        nonce="n1",
        created=T0,
    )
    return signer, signed


def test_the_cosign_baseline_still_verifies(cosign):
    signer, signed = cosign
    assert verify_live_authority_cosign(
        signed, signer.get_public_key_multikey(), expected_nonce="n1", now=AT
    ).ok


@pytest.mark.parametrize("proof_value", ["z0OIl", "zIII", "z" + "0" * 90])
def test_a_proof_value_that_is_not_base58_is_refused(cosign, proof_value):
    signer, signed = cosign
    result = verify_live_authority_cosign(
        dict(signed, proofValue=proof_value),
        signer.get_public_key_multikey(),
        expected_nonce="n1",
        now=AT,
    )
    assert result.ok is False and result.reason == "cosign_bad_proof_value"


@pytest.mark.parametrize("authority_value", [["x"], {"a": 1}, 5, None])
def test_an_odd_authority_field_is_a_refusal(cosign, authority_value):
    signer, signed = cosign
    result = verify_live_authority_cosign(
        dict(signed, authority=authority_value),
        signer.get_public_key_multikey(),
        expected_nonce="n1",
        now=AT,
    )
    assert result.ok is False


@pytest.mark.parametrize("epoch", [2**53, -1, True])
def test_a_cosign_epoch_out_of_range_is_refused(cosign, epoch):
    signer, signed = cosign
    result = verify_live_authority_cosign(
        dict(signed, authorityEpoch=epoch),
        signer.get_public_key_multikey(),
        expected_nonce="n1",
        now=AT,
    )
    assert result.ok is False and result.reason == "cosign_bad_epoch"


# ---------------------------------------------------------------------------
# L1 (cross-language): the clock skew is 0 to 120 seconds, as in the ports
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("skew", [-1, 121, 600, 10**9, 1.5, True, "30", float("nan")])
def test_a_clock_skew_outside_0_to_120_is_a_caller_error(authority, skew):
    signer, state = authority
    with pytest.raises(ValueError):
        verify_authority_state(
            state, signer.get_public_key_multikey(), at_time=AT, clock_skew_seconds=skew
        )


@pytest.mark.parametrize("skew", [0, 30, 120, 120.0])
def test_a_clock_skew_inside_the_range_works(authority, skew):
    signer, state = authority
    ok, passport = verify_authority_state(
        state, signer.get_public_key_multikey(), at_time=AT, clock_skew_seconds=skew
    )
    assert ok and passport.authority_epoch == 6


# ---------------------------------------------------------------------------
# Epochs are whole numbers from 0 to 2^53 - 1
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("epoch", [2**53, 2**64])
def test_an_authority_state_epoch_above_the_safe_range_is_refused(authority, epoch):
    signer, state = authority
    bad = copy.deepcopy(state)
    bad["credentialSubject"]["authorityEpoch"] = epoch
    if epoch >= 2**64:
        # A whole number past 64 bits cannot be signed. Put it into a signed
        # state afterwards: the check still refuses it, without an exception.
        with pytest.raises(ValueError, match="outside the 64-bit range"):
            _resigned(signer, bad)
        bad = _resigned(signer, copy.deepcopy(state))
        bad["credentialSubject"]["authorityEpoch"] = epoch
    else:
        bad = _resigned(signer, bad)
    assert verify_authority_state(bad, signer.get_public_key_multikey(), at_time=AT) == (
        False,
        None,
    )
    with pytest.raises(AuthorityStateError):
        read_authority_epoch(bad)


def test_the_largest_safe_epoch_is_accepted(authority):
    signer, _ = authority
    state = sign_authority_state(
        signer, MAX_AUTHORITY_EPOCH, status="active", valid_from=T0, created=T0
    )
    ok, passport = verify_authority_state(state, signer.get_public_key_multikey(), at_time=AT)
    assert ok and passport.authority_epoch == MAX_AUTHORITY_EPOCH
    assert read_authority_epoch(state) == MAX_AUTHORITY_EPOCH


def test_an_authority_state_above_the_safe_range_cannot_be_built(authority):
    signer, _ = authority
    with pytest.raises(AuthorityStateError):
        build_authority_state(signer.did, 2**53)


@pytest.mark.parametrize("bad", [-1, 2**53, 2**64, True, 1.5, "5"])
@pytest.mark.parametrize("tier", ["routine", "sensitive", "critical"])
def test_freshness_refuses_epochs_out_of_range(bad, tier):
    with pytest.raises(ValueError):
        evaluate_authority_freshness(tier=tier, live_pass_epoch=bad, last_seen_epoch=5)
    with pytest.raises(ValueError):
        evaluate_authority_freshness(tier=tier, live_pass_epoch=5, last_seen_epoch=bad)


def test_freshness_comparison_is_unchanged_inside_the_range():
    top = MAX_AUTHORITY_EPOCH
    assert evaluate_authority_freshness(
        tier="sensitive", live_pass_epoch=top, last_seen_epoch=top
    ).allow
    stale = evaluate_authority_freshness(tier="sensitive", live_pass_epoch=0, last_seen_epoch=top)
    assert stale.allow is False and stale.reason.startswith("authority_epoch_stale")
    unknown = evaluate_authority_freshness(
        tier="sensitive", live_pass_epoch=None, last_seen_epoch=3
    )
    assert unknown.reason == "authority_epoch_unknown:live_pass=?,seen=3"
