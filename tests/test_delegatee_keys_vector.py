"""Replay test-vectors/delegatee-keys/vector.json through the Python package.
The Rust core replays the same file (core/vouch-core/tests/delegatee_keys_vector.rs)."""

import importlib.util
import json
from datetime import datetime
from pathlib import Path

import pytest

from vouch.delegation.grants import agent_line, read_agent_line
from vouch.policy._names import callers_by_name

pytestmark = pytest.mark.post_quantum_default

HERE = Path(__file__).resolve().parents[1] / "test-vectors" / "delegatee-keys"
VECTOR = json.loads((HERE / "vector.json").read_text(encoding="utf-8"))


def _generator():
    spec = importlib.util.spec_from_file_location("delegatee_keys_generate", HERE / "generate.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


GENERATE = _generator()


def _named(entries):
    return {"argvalues": entries, "ids": [entry["name"] for entry in entries]}


@pytest.mark.parametrize("case", **_named(VECTOR["cases"]))
def test_the_core_gives_the_answer(case):
    assert GENERATE.replay(case["request"]) == case["expect"]


@pytest.mark.parametrize("case", **_named(VECTOR["cases"]))
def test_the_verifier_gives_the_answer(case):
    """The same through ``Verifier.verify``, with its own look-ups."""
    from vouch.verifier import MissingMLDSAKeyError, Verifier

    request = case["request"]
    if "callersByName" not in request:
        pytest.skip("the verifier always sends the names")
    now = datetime.strptime(request["now"], "%Y-%m-%dT%H:%M:%S%z")
    try:
        outcome = Verifier.verify(
            request["credential"],
            trusted_root=request["trustedRoot"],
            mldsa_key_resolver=request["mldsaKeys"].get,
            slhdsa128_key_resolver=request["slhdsa128Keys"].get,
            key_resolver=request.get("resolvedKeys", {}).get,
            _callers_by_name=request["callersByName"],
            require_post_quantum=request.get("requirePostQuantum", True),
            now=now,
            check_status=False,
            replay_store=False,
        )
    except MissingMLDSAKeyError:
        assert case["expect"] == {"error": "missing_mldsa_key"}
        return
    if case["expect"].get("valid"):
        assert outcome.valid
        assert outcome.passport.key_named_by == case["expect"]["keyNamedBy"]
    else:
        assert not outcome.valid
        assert outcome.reason == case["expect"]["reason"]


@pytest.mark.parametrize("line", **_named(VECTOR["lines"]))
def test_an_agents_line(line):
    if line["read"] is None:
        with pytest.raises(ValueError):
            read_agent_line(line["text"])
        return
    did, keys = read_agent_line(line["text"])
    assert {"did": did, "delegateeKeys": keys} == line["read"]
    assert agent_line(did, **(keys or {})) == line["text"].strip()


@pytest.mark.parametrize("entry", **_named(VECTOR["names"]))
def test_the_names_of_a_policy(entry):
    assert callers_by_name(entry["document"], entry["also"]) == entry["dids"]


@pytest.mark.parametrize("walk", **_named(VECTOR["walks"]))
def test_the_keys_named_one_grant_further_down(walk):
    from vouch.delegation.grants import note_named_keys

    request, said = walk["request"], walk["expect"]["ok"]
    noted = note_named_keys(
        request["named"],
        request["grant"],
        given=request["given"],
        require_post_quantum=request["requirePostQuantum"],
        by_name=request["byName"],
    )
    assert noted == said.get("problem", said.get("named"))


@pytest.mark.parametrize("fleet", **_named(VECTOR["fleets"]))
def test_the_fleet_verifier_gives_the_answer(fleet):
    assert GENERATE.replay_fleet(fleet) == fleet["expect"]


@pytest.mark.parametrize("entry", **_named(VECTOR["vitalsKeys"]))
def test_a_card_names_the_keys_of_its_vitals_service(entry):
    assert GENERATE.replay_vitals_keys(entry["request"]) == entry["expect"]


@pytest.mark.parametrize("entry", **_named(VECTOR["tiers"]))
def test_the_strictest_tier(entry):
    from vouch import _corecall

    assert _corecall.call("policy_rules", entry["request"])["tier"] == entry["tier"]


@pytest.mark.parametrize("entry", **_named(VECTOR["guards"]))
def test_the_guard_gives_the_answer(entry):
    assert GENERATE.replay_guard(entry) == entry["expect"]


@pytest.mark.parametrize(
    "error, allowed",
    [
        (TimeoutError("too slow"), True),
        (ValueError("offline"), True),
        (json.JSONDecodeError("not JSON", "<html>", 0), False),
    ],
    ids=["a-timeout", "offline", "no-json"],
)
def test_both_pins_stand_in_for_a_document_that_did_not_come(error, allowed):
    """An answer that came and is no document is refused all the same."""
    (entry,) = [
        e for e in VECTOR["guards"] if e["name"] == "a-did-document-of-another-did-and-both-pins"
    ]

    def did_fetch(did):
        raise error

    assert GENERATE.replay_guard(entry, did_fetch)["allowed"] is allowed


@pytest.mark.parametrize(
    "name, why",
    [
        ("a-did-log-that-is-deactivated-and-both-pins", "did_deactivated"),
        ("a-grant-with-a-did-log-that-is-deactivated-and-both-pins", "did_deactivated"),
        ("a-did-log-with-a-broken-hash-chain-and-both-pins", None),
        ("a-grant-with-a-did-log-with-a-broken-hash-chain-and-both-pins", "not known"),
    ],
)
def test_the_log_line_says_that_the_did_is_deactivated(name, why, caplog):
    (entry,) = [e for e in VECTOR["guards"] if e["name"] == name]
    assert not GENERATE.replay_guard(entry)["allowed"]
    line = caplog.text
    assert "DENY" in line
    if why is None:
        assert "deactivated" not in line
    else:
        assert why in line


@pytest.mark.parametrize("entry", **_named(VECTOR["webhooks"]))
def test_the_webhook_gives_the_answer(entry):
    assert GENERATE.replay_webhook(entry) == entry["expect"]


@pytest.mark.parametrize("entry", **_named(VECTOR["guards"]))
def test_the_guard_tells_the_core_whom_it_names(entry, monkeypatch):
    """No answer a guard gives rests on names it did not send."""
    from vouch import _corecall

    asked = []
    real = _corecall.call

    def seen(entry_name, request, *more):
        answer = real(entry_name, request, *more)
        if entry_name == "verify_decision":
            asked.append("callersByName" in request and not answer.get("namesNotSent"))
        return answer

    monkeypatch.setattr(_corecall, "call", seen)
    answer = GENERATE.replay_guard(entry)
    # A chain with a broken grant is refused before the core is asked.
    assert all(asked) and (asked or not answer["allowed"])
