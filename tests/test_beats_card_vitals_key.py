"""start_heartbeats takes the ML-DSA key a job card names for its vitals
service (countedAt.vitalsKeys), as it takes the service's DID from the card."""

from typing import Any, Dict

import pytest

from vouch import AgentIdentity
from vouch.heartbeat import _beats
from vouch.heartbeat._beats import HeartbeatError

pytestmark = pytest.mark.post_quantum_default

VITALS = "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH"


def _card(keys: Any = None) -> Dict[str, Any]:
    counted: Dict[str, Any] = {"vitals": VITALS}
    if keys is not None:
        counted["vitalsKeys"] = keys
    job = {"format": 1, "title": "t", "lines": [], "countedAt": counted}
    return {"credentialSubject": {"intent": {"policy": {"job": job}}}}


def _key() -> str:
    return AgentIdentity(persist=False).signer.public_key_mldsa_multikey()


def test_the_key_the_card_names_is_used():
    key = _key()
    keys: Dict[str, Dict[str, Any]] = {}
    _beats._add_card_vitals_key(keys, _card({"mldsa": key}))
    assert keys == {VITALS: {"mldsa": key, "ed25519": VITALS}}


def test_a_card_that_names_no_key_adds_nothing():
    keys: Dict[str, Dict[str, Any]] = {}
    _beats._add_card_vitals_key(keys, _card())
    assert keys == {}


def test_the_same_key_given_twice_is_fine_and_another_is_refused():
    key = _key()
    keys = {VITALS: {"mldsa": key, "ed25519": VITALS}}
    _beats._add_card_vitals_key(keys, _card({"mldsa": key}))
    assert keys[VITALS]["mldsa"] == key
    with pytest.raises(HeartbeatError, match="another ML-DSA key"):
        _beats._add_card_vitals_key(keys, _card({"mldsa": _key()}))


def test_a_key_that_is_not_ml_dsa_is_refused():
    with pytest.raises(HeartbeatError):
        _beats._add_card_vitals_key({}, _card({"mldsa": "z6MkNotAKey"}))
