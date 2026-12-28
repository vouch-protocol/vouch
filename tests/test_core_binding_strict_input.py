"""The Python binding of the Rust core reads every request strictly, refuses a
delegation chain that comes back to a principal, and checks a status list
against the verifier's required suites."""

import json

import pytest

from vouch import _core

NOW = "2026-04-26T10:00:00Z"


def _chain(*hops):
    return [{"issuer": i, "subject": s, "intent": {"action": "read"}} for i, s in hops]


def test_a_delegation_chain_naming_a_member_twice_is_malformed() -> None:
    text = (
        '{"chain": [{"issuer": "did:web:r", "subject": "did:web:a", '
        '"intent": {"action": "delete", "action": "read"}}], "nowIso": "%s"}' % NOW
    )
    verdict = json.loads(_core.validate_delegation_chain(text))
    assert verdict["code"] == "malformed_delegation"


def test_a_chain_that_comes_back_to_a_principal_is_refused() -> None:
    for hops in (
        [("did:web:r", "did:web:a"), ("did:web:a", "did:web:b"), ("did:web:b", "did:web:a")],
        [("did:web:r", "did:web:a"), ("did:web:a", "did:web:r")],
        [("did:web:r", "did:web:r")],
    ):
        request = json.dumps({"chain": _chain(*hops), "nowIso": NOW})
        assert json.loads(_core.validate_delegation_chain(request))["code"] == "delegation_cycle"
    straight = json.dumps({"chain": _chain(("did:web:r", "did:web:a")), "nowIso": NOW})
    assert json.loads(_core.validate_delegation_chain(straight)) == {"valid": True}


@pytest.mark.parametrize("entry", ["verify_decision", "verify_did_webvh_log", "status_list_rules"])
def test_a_request_naming_a_member_twice_is_refused(entry: str) -> None:
    text = '{"credential": {"issuer": "did:web:a", "issuer": "did:web:b"}, "now": "%s"}' % NOW
    with pytest.raises(_core.CoreError, match="duplicate"):
        _core.call(entry, text)


def test_a_status_list_check_takes_required_suites() -> None:
    request = {
        "op": "validate",
        "list": {},
        "issuer": "did:web:a",
        "now": NOW,
        "requireSuites": ["slhdsa128-jcs-2024"],
    }
    assert json.loads(_core.call("status_list_rules", json.dumps(request)))["ok"] is False
    request["requireSuites"] = ["rsa"]
    with pytest.raises(_core.CoreError):
        _core.call("status_list_rules", json.dumps(request))
