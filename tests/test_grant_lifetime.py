"""credential.maxGrantLifetime: the policy option that limits how long a grant
may last, at call time in the guard, in ``vouch.verify`` and ``vouch verify``,
and when the MCP signer makes a grant.

The decision itself is pinned by ``test-vectors/grant-lifetime/cases.json``,
which the TypeScript and Go tests run too.
"""

from __future__ import annotations

import copy
import dataclasses
import json
from pathlib import Path

import pytest
from _guard_kit import TARGET, allow_all, identity, policy

import vouch
from vouch.delegation.grants import grant_chain
from vouch.exceptions import PolicyError
from vouch.guard import Call, Guard
from vouch.guard._engine import DETAIL_GRANT_LIFETIME
from vouch.policy import Policy, _duration, grant_too_long
from vouch.replay import MemoryNonceTracker
from vouch.verifier import REASON_POLICY_GRANT_LIFETIME

VECTORS = Path(__file__).resolve().parent.parent / "test-vectors" / "grant-lifetime" / "cases.json"
CASES = json.loads(VECTORS.read_text(encoding="utf-8"))["cases"]
DAY = 86400
INTENT = {"action": "read_events", "target": TARGET, "resource": "calendar/work"}


@pytest.mark.parametrize("case", CASES, ids=[c["name"] for c in CASES])
def test_shared_vectors(case):
    limit = None if case["limit"] is None else _duration(case["limit"])
    windows = [tuple(w) for w in case["windows"]]
    assert grant_too_long(windows, limit) == case["expect"]


# -- the policy file ------------------------------------------------------------


def test_the_option_is_optional_and_reads_back_as_written():
    assert Policy.from_dict({"version": 1}, env={}).credential.max_grant_lifetime is None
    loaded = Policy.from_dict({"version": 1, "credential": {"maxGrantLifetime": "30d"}}, env={})
    assert loaded.credential.max_grant_lifetime == 30 * DAY
    assert loaded.to_dict()["credential"]["maxGrantLifetime"] == "30d"
    assert (
        "maxGrantLifetime" not in Policy.from_dict({"version": 1}, env={}).to_dict()["credential"]
    )


@pytest.mark.parametrize("value", ["59s", "401d", "0s"])
def test_a_limit_out_of_bounds_does_not_load(value):
    with pytest.raises(PolicyError, match="maxGrantLifetime: must be between 1m and 400d"):
        Policy.from_dict({"version": 1, "credential": {"maxGrantLifetime": value}}, env={})


@pytest.mark.parametrize("value", [3600, "1 hour", "1h ", None, True])
def test_a_limit_that_is_not_a_duration_does_not_load(value):
    with pytest.raises(PolicyError, match="maxGrantLifetime: must be a duration"):
        Policy.from_dict({"version": 1, "credential": {"maxGrantLifetime": value}}, env={})


@pytest.mark.parametrize("seconds", [59, 400 * DAY + 1, float("inf")])
def test_a_guard_refuses_a_hand_built_policy_out_of_bounds(seconds):
    base = policy({"roots": ["did:web:example.com"]}, [allow_all()])
    bad = dataclasses.replace(
        base, credential=dataclasses.replace(base.credential, max_grant_lifetime=seconds)
    )
    with pytest.raises(PolicyError, match="maxGrantLifetime must be between 1m and 400d"):
        Guard(bad, replay_store=MemoryNonceTracker())


# -- the guard, at call time ----------------------------------------------------


def _chain(*grant_seconds, leaf_seconds=60):
    """A call signed at the end of a chain of grants, root first, each lasting
    the seconds given. Returns (root DID, call credential)."""
    root_did, root = identity()
    holder = root
    grants = None
    for seconds in grant_seconds:
        next_did, nxt = identity()
        grant = holder.sign(
            intent={**INTENT, "delegatee": next_did},
            valid_seconds=seconds,
            parent_credential=grants,
        )
        grants = grant if grants is None else grant_chain(grants, grant)
        holder = nxt
    leaf = holder.sign(intent=INTENT, parent_credential=grants, valid_seconds=leaf_seconds)
    return root_did, leaf


def _guard(root_did, limit=None, store=None):
    credential = {"maxGrantLifetime": limit} if limit else {}
    return Guard(
        policy(
            {"roots": [root_did]},
            [allow_all()],
            checks={"revocation": False},
            credential=credential,
        ),
        replay_store=store if store is not None else MemoryNonceTracker(),
    )


def _call():
    return Call(action="read_events", resource="calendar/work")


def test_a_long_grant_is_refused_and_the_call_is_not_used_up():
    root, leaf = _chain(30 * DAY)
    store = MemoryNonceTracker()
    decision = _guard(root, "7d", store).check(json.dumps(leaf), _call())
    assert (decision.allowed, decision.reason, decision.detail) == (
        False,
        "credential did not verify",
        DETAIL_GRANT_LIFETIME,
    )
    # Nothing was marked: the same call passes a guard with a longer limit
    # that shares the store.
    assert _guard(root, "30d", store).check(json.dumps(leaf), _call()).allowed


def test_without_the_option_a_long_grant_is_accepted():
    root, leaf = _chain(30 * DAY)
    assert _guard(root).check(json.dumps(leaf), _call()).allowed


def test_a_short_last_grant_under_long_ones_is_refused():
    root, leaf = _chain(30 * DAY, 30 * DAY, 3600)
    assert len(leaf["credentialSubject"]["delegationChain"]) == 3
    decision = _guard(root, "7d").check(json.dumps(leaf), _call())
    assert decision.detail == DETAIL_GRANT_LIFETIME
    assert _guard(root, "30d").check(json.dumps(leaf), _call()).allowed


def test_a_grant_exactly_at_the_limit_is_accepted_and_one_second_more_is_not():
    root, leaf = _chain(3600)
    assert _guard(root, "1h").check(json.dumps(leaf), _call()).allowed
    root, leaf = _chain(3601)
    assert _guard(root, "1h").check(json.dumps(leaf), _call()).detail == DETAIL_GRANT_LIFETIME


@pytest.mark.parametrize("new_end", ["2099-01-01T00:00:00Z", None, "shorter"])
def test_a_tampered_grant_end_fails_its_signature_first(new_end):
    root, leaf = _chain(3 * DAY)
    forged = copy.deepcopy(leaf)
    grant = forged["credentialSubject"]["delegationChain"][0]["parentCredential"]
    if new_end is None:
        del grant["validUntil"]
    elif new_end == "shorter":
        # Cut short to slip under the limit: the signature no longer holds.
        grant["validUntil"] = grant["validFrom"]
    else:
        grant["validUntil"] = new_end
    decision = _guard(root, "7d").check(json.dumps(forged), _call())
    assert decision.allowed is False
    assert decision.reason == "credential did not verify"
    assert decision.detail != DETAIL_GRANT_LIFETIME


# -- vouch.verify, on a grant and on a call -----------------------------------


def _verify_policy(root_did, limit):
    base = policy(
        {"roots": [root_did]},
        [allow_all()],
        checks={"revocation": False, "requireResource": False},
        credential={"maxLifetime": "12h", "maxGrantLifetime": limit},
    )
    return base


def test_verify_refuses_a_grant_longer_than_the_limit():
    root_did, root = identity()
    agent_did, _ = identity()
    grant = root.sign(intent={**INTENT, "delegatee": agent_did}, valid_seconds=7200)
    ok, _ = vouch.verify(grant, as_grant=True, policy=_verify_policy(root_did, "1h"))
    assert ok is False
    outcome = vouch.verify(grant, as_grant=True, policy=_verify_policy(root_did, "1h"))
    assert outcome.reason == REASON_POLICY_GRANT_LIFETIME
    ok, passport = vouch.verify(grant, as_grant=True, policy=_verify_policy(root_did, "2h"))
    assert ok and passport.iss == root_did


def test_verify_checks_the_grants_a_call_carries():
    root_did, leaf = _chain(7200)
    p = _verify_policy(root_did, "1h")
    store = MemoryNonceTracker()
    outcome = vouch.verify(leaf, policy=p, replay_store=store)
    assert (outcome[0], outcome.reason) == (False, REASON_POLICY_GRANT_LIFETIME)
    # Refused before it was marked used: it still verifies once under a
    # policy that allows the grant.
    assert vouch.verify(leaf, policy=_verify_policy(root_did, "2h"), replay_store=store)[0]


def test_verify_checks_a_tampered_grant_signature_first():
    root_did, root = identity()
    agent_did, _ = identity()
    grant = root.sign(intent={**INTENT, "delegatee": agent_did}, valid_seconds=600)
    forged = dict(grant, validUntil="2099-01-01T00:00:00Z")
    outcome = vouch.verify(forged, as_grant=True, policy=_verify_policy(root_did, "1h"))
    assert outcome[0] is False
    assert outcome.reason != REASON_POLICY_GRANT_LIFETIME


# -- the MCP signer does not make a grant longer than the limit -------------------


def test_the_mcp_signer_refuses_to_make_a_longer_grant(monkeypatch):
    pytest.importorskip("mcp", reason="MCP SDK not installed")
    from vouch.servers import mcp_signer

    loaded = Policy.from_dict(
        {
            "version": 1,
            "credential": {"maxGrantLifetime": "10m"},
            "signing": {"allowGrants": True},
        },
        env={},
    )
    monkeypatch.setattr(mcp_signer, "_policy", lambda: loaded)
    monkeypatch.setattr(mcp_signer, "resolve_signer", lambda: identity()[1])
    answer = mcp_signer.delegate(
        "read_events", TARGET, "calendar/work", to="did:key:z6Mkexample", valid_seconds=3600
    )
    assert "credential.maxGrantLifetime" in answer
    assert answer.startswith("Error: a grant may last at most 600 seconds")


# -- vouch verify, with a server's policy -----------------------------------------


@pytest.fixture
def cli_home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("VOUCH_DIR", str(tmp_path / ".vouch"))
    monkeypatch.delenv("VOUCH_POLICY", raising=False)
    monkeypatch.chdir(tmp_path)


def _cli_verify(capsys, value, *argv):
    from vouch import cli

    with open("c.json", "w", encoding="utf-8") as handle:
        json.dump(value, handle)
    capsys.readouterr()
    code = cli.main(["verify", "c.json", *argv])
    out = capsys.readouterr()
    assert "Traceback" not in out.err
    return code, out.out + out.err


def _cli_policy(root_did, limit):
    document = {
        "version": 1,
        "target": TARGET,
        "trust": {"roots": [root_did]},
        "credential": {"maxGrantLifetime": limit},
        "rules": [allow_all()],
    }
    with open("p.json", "w", encoding="utf-8") as handle:
        json.dump(document, handle)
    return "p.json"


def test_vouch_verify_refuses_a_long_grant_under_a_policy_that_limits_it(cli_home, capsys):
    root_did, root = identity()
    agent_did, agent = identity()
    grant = root.sign(intent={**INTENT, "delegatee": agent_did}, valid_seconds=2 * DAY)
    code, said = _cli_verify(capsys, grant, "--policy", _cli_policy(root_did, "1d"))
    assert code == 1 and REASON_POLICY_GRANT_LIFETIME in said
    assert "--valid-for 1d on vouch delegate" in said
    assert _cli_verify(capsys, grant, "--policy", _cli_policy(root_did, "2d"))[0] == 0
    # A grant chain file: every grant counts, the last one too.
    next_did, _ = identity()
    sub = agent.sign(
        intent={**INTENT, "delegatee": next_did}, valid_seconds=3600, parent_credential=grant
    )
    chain = grant_chain(grant, sub)
    code, said = _cli_verify(capsys, chain, "--policy", _cli_policy(root_did, "1d"))
    assert code == 1 and REASON_POLICY_GRANT_LIFETIME in said
    assert _cli_verify(capsys, chain, "--policy", _cli_policy(root_did, "2d"))[0] == 0
    # A call made under it, with --json.
    leaf = json.loads(json.dumps(agent.sign(intent=INTENT, parent_credential=grant)))
    code, said = _cli_verify(capsys, leaf, "--policy", _cli_policy(root_did, "1d"), "--json")
    assert code == 1 and json.loads(said)["reason"] == REASON_POLICY_GRANT_LIFETIME


def test_vouch_verify_checks_a_forged_grant_signature_first(cli_home, capsys):
    root_did, root = identity()
    agent_did, _ = identity()
    grant = root.sign(intent={**INTENT, "delegatee": agent_did}, valid_seconds=3600)
    forged = dict(grant, validUntil="2099-01-01T00:00:00Z")
    code, said = _cli_verify(capsys, forged, "--policy", _cli_policy(root_did, "1d"))
    assert code == 1 and REASON_POLICY_GRANT_LIFETIME not in said


def test_the_mcp_signer_cuts_its_default_to_the_limit(monkeypatch):
    pytest.importorskip("mcp", reason="MCP SDK not installed")
    from vouch.servers import mcp_signer

    agent_did, _ = identity()
    loaded = Policy.from_dict(
        {
            "version": 1,
            "trust": {"allowAnyIssuer": True},
            "credential": {"maxGrantLifetime": "1m"},
            "signing": {"allowGrants": True},
            "rules": [allow_all(), allow_all(agent_did)],
        },
        env={},
    )
    monkeypatch.setattr(mcp_signer, "_policy", lambda: loaded)
    monkeypatch.setattr(mcp_signer, "resolve_signer", lambda: identity()[1])
    answer = mcp_signer.delegate("read_events", TARGET, "calendar/work", to=agent_did)
    grant = json.loads(answer)
    assert "validUntil" in grant, answer
    assert grant_too_long([(grant["validFrom"], grant["validUntil"])], 60) is None
