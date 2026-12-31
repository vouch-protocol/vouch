"""
The identity-chain pinned-keys vector (test-vectors/identity-chain-pins).

A pinned key finds a DID's key. It never makes that DID a starting point for
the action's chain of grants: the chain must start at the trusted root. Every
SDK runs these same cases and must give the same answer.
"""

import copy
import json
import os

import pytest

from vouch.identity.root_of_trust import verify_identity_chain

VECTOR_PATH = os.path.join(
    os.path.dirname(__file__), "..", "test-vectors", "identity-chain-pins", "vector.json"
)

with open(VECTOR_PATH, encoding="utf-8") as f:
    VECTOR = json.load(f)


def _check(identity, action, recognized=None, **overrides):
    options = {
        "trusted_root": VECTOR["trustedRoot"],
        "action_credential": action,
        "pinned_keys": VECTOR["pinnedKeys"],
        "require_post_quantum": False,
        "replay_store": False,
    }
    options.update(overrides)
    return verify_identity_chain(identity, recognized or VECTOR["recognized"], **options)


@pytest.mark.parametrize("case", VECTOR["cases"], ids=lambda c: c["name"])
def test_vector_case(case):
    result = _check(
        case["identity"],
        case["action"],
        recognized=case["recognized"],
        trusted_root=case["trustedRoot"],
    )
    assert result.ok is case["expected"]["ok"], result.reason
    assert result.reason == case["expected"]["reason"]


def test_each_refusal_has_its_own_reason():
    reasons = {c["name"]: c["expected"]["reason"] for c in VECTOR["cases"]}
    assert reasons["grant_from_pinned_only_did_refused"] == "action_chain_untrusted_root"
    assert reasons["forged_chain_refused"] == "action_proof_invalid"


def _case(name):
    return next(c for c in VECTOR["cases"] if c["name"] == name)


def test_vector_has_the_five_cases():
    names = {c["name"] for c in VECTOR["cases"]}
    assert names == {
        "grant_from_pinned_only_did_refused",
        "grant_from_trusted_root_passes",
        "did_web_agent_pinned_key_no_chain_passes",
        "forged_chain_refused",
        "pinned_did_web_root_named_as_trusted_root_passes",
    }


def test_a_did_web_root_is_found_only_through_its_pin():
    case = _case("pinned_did_web_root_named_as_trusted_root_passes")
    pins = {k: v for k, v in VECTOR["pinnedKeys"].items() if k != "did:web:root.example"}
    result = _check(
        case["identity"],
        case["action"],
        recognized=case["recognized"],
        trusted_root=case["trustedRoot"],
        pinned_keys=pins,
    )
    assert not result.ok


def test_a_grant_from_a_pinned_only_did_is_refused_and_from_the_root_passes():
    pinned = _case("grant_from_pinned_only_did_refused")
    assert not _check(pinned["identity"], pinned["action"]).ok
    root = _case("grant_from_trusted_root_passes")
    result = _check(root["identity"], root["action"])
    assert result.ok, result.reason


def test_naming_the_pinned_did_as_trusted_root_does_not_rescue_the_chain():
    # The recognition is signed by the real root, so a caller who names the
    # pinned DID as its root gets no chain at all.
    case = _case("grant_from_pinned_only_did_refused")
    result = _check(case["identity"], case["action"], trusted_root="did:web:pinned.example")
    assert not result.ok


def test_grant_from_root_passes_without_any_pinned_keys():
    case = _case("grant_from_trusted_root_passes")
    result = _check(case["identity"], case["action"], pinned_keys=None)
    assert result.ok, result.reason


def test_did_web_agent_without_its_pinned_key_is_refused():
    case = _case("did_web_agent_pinned_key_no_chain_passes")
    pins = {k: v for k, v in VECTOR["pinnedKeys"].items() if k != "did:web:agent.example"}
    result = _check(case["identity"], case["action"], pinned_keys=pins)
    assert not result.ok


def test_did_web_agent_with_a_wrong_pinned_key_is_refused():
    case = _case("did_web_agent_pinned_key_no_chain_passes")
    pins = dict(VECTOR["pinnedKeys"])
    pins["did:web:agent.example"] = VECTOR["pinnedKeys"]["did:web:pinned.example"]
    result = _check(case["identity"], case["action"], pinned_keys=pins)
    assert not result.ok


def test_grant_from_root_with_a_tampered_action_is_refused():
    case = _case("grant_from_trusted_root_passes")
    action = copy.deepcopy(case["action"])
    action["credentialSubject"]["intent"]["resource"] = "https://store.example/orders/2"
    result = _check(case["identity"], action)
    assert not result.ok
