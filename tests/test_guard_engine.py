"""The guard engine: one decision, in a fixed order, with fixed refusals.

Ported from the MCP guard, gate, decorator and Hasura suites when the guards
became one engine. Every refusal in the vocabulary keeps an adversarial test:
malformed, replayed, tampered, wrong key, wrong call.
"""

from __future__ import annotations

import asyncio
import json
import logging
import threading
import time

import pytest
from _guard_kit import TARGET, World, allow_all, guard, identity, policy

from vouch.exceptions import PolicyError
from vouch.guard import Call, Guard, call_resource
from vouch.guard._engine import REASONS
from vouch.replay import MemoryReplayStore
from vouch.verifier import REASON_UNPINNED_DID_KEY

ARGS = {"calendar": "work"}


def signed(signer, action="read_events", resource="calendar/work", target=TARGET, **kw):
    return json.dumps(signer.sign({"action": action, "target": target, "resource": resource}, **kw))


def call(action="read_events", resource="calendar/work", **kw):
    return Call(action, resource, **kw)


# ---------------------------------------------------------------------------
# Building a guard
# ---------------------------------------------------------------------------


def test_a_guard_must_know_who_may_call():
    with pytest.raises(PolicyError, match="who may call"):
        Guard(policy({}, [allow_all()]))


def test_a_guard_with_no_rules_refuses_to_be_built():
    did, _ = identity()
    with pytest.raises(PolicyError, match="no rules"):
        Guard(policy({"issuers": [did]}, []))


def test_requiring_a_chain_without_roots_is_a_policy_error():
    did, _ = identity()
    with pytest.raises(PolicyError, match="nothing says where a chain may start"):
        policy({"issuers": [did]}, [allow_all()], checks={"chain": "required"})


def test_accepting_delegates_needs_roots():
    did, _ = identity()
    with pytest.raises(PolicyError, match="accepting delegates needs trust.roots"):
        policy({"issuers": [did], "acceptDelegates": True}, [allow_all()])


@pytest.mark.parametrize("value", ["0s", "13h", "3600", 3600])
def test_the_lifetime_cap_stays_inside_the_replay_window(value):
    did, _ = identity()
    with pytest.raises(PolicyError):
        policy({"issuers": [did]}, [allow_all()], credential={"maxLifetime": value})


def test_unknown_policy_keys_are_errors_and_all_errors_are_reported():
    did, _ = identity()
    with pytest.raises(PolicyError) as caught:
        policy({"issuers": [did], "isuers": []}, [allow_all()], checks={"revocaton": False})
    text = str(caught.value)
    assert 'unknown key "isuers"' in text and 'unknown key "revocaton"' in text


def test_a_tier_that_checks_authority_needs_an_authority_source():
    did, _ = identity()
    p = policy(
        {"issuers": [did]},
        [allow_all()],
        freshness={"tiers": {"sensitive": {"authority": {"enforceEpoch": True}}}},
    )
    with pytest.raises(PolicyError, match="authority source"):
        Guard(p)


def test_a_tier_that_requires_a_session_needs_trusted_vitals():
    did, _ = identity()
    p = policy(
        {"issuers": [did]},
        [allow_all()],
        freshness={"tiers": {"critical": {"requireSession": True}}},
    )
    with pytest.raises(PolicyError, match="vitals"):
        Guard(p)


def test_a_replay_store_cannot_be_turned_off():
    did, _ = identity()
    for bad in (False, "memory", {}):
        with pytest.raises(PolicyError):
            Guard(policy({"issuers": [did]}, [allow_all()]), replay_store=bad)


def test_every_guard_shares_the_process_replay_store_by_default():
    """One credential is accepted once across every guard and vouch.verify."""
    import vouch

    did, signer = identity()
    p = policy({"issuers": [did]}, [allow_all()], checks={"revocation": False})
    first, second = Guard(p), Guard(p)
    cred = signed(signer)
    assert first.check(cred, call()).allowed
    assert second.check(cred, call()).reason == "credential already used"
    other = signed(signer, resource="calendar/home")
    assert vouch.verify(other, trusted_root=[did])[0] is True
    assert first.check(other, call(resource="calendar/home")).reason == "credential already used"


# ---------------------------------------------------------------------------
# Step 1: reading the credential
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "raw, expected",
    [
        (None, ("no credential", None)),
        ("", ("no credential", None)),
        ("not json", ("credential not readable", "not valid JSON")),
        ("[1, 2]", ("credential not readable", "credential must be a JSON object")),
        ("[" * 200 + "]" * 200, ("credential not readable", "nested too deeply")),
        (0, ("credential not readable", "credential must be a JSON object")),
        (False, ("credential not readable", "credential must be a JSON object")),
        ([], ("credential not readable", "credential must be a JSON object")),
        ({}, ("credential did not verify", "no issuer")),
        ('{"issuer": 7}', ("credential did not verify", "no issuer")),
        ('{"issuer": ["did:key:z6Mk"]}', ("credential did not verify", "no issuer")),
        # The same limits and the same words in Python, TypeScript and Go.
        ('{"a":' * 64 + "1" + "}" * 64, ("credential did not verify", "no issuer")),
        ('{"a":' * 65 + "1" + "}" * 65, ("credential not readable", "nested too deeply")),
        ('{"issuer": NaN}', ("credential not readable", "not valid JSON")),
        ('{"a": -Infinity}', ("credential not readable", "not valid JSON")),
        ('{"a": 1e400}', ("credential not readable", "not valid JSON")),
        ('{"a": 1' + "0" * 400 + "}", ("credential not readable", "not valid JSON")),
        ('{"a": 1' + "0" * 5000 + "}", ("credential not readable", "not valid JSON")),
        ({"a": float("inf")}, ("credential not readable", "credential must be a JSON object")),
        ({"a": object()}, ("credential not readable", "credential must be a JSON object")),
    ],
)
def test_unreadable_credentials_get_fixed_details(raw, expected):
    did, _ = identity()
    decision = guard({"issuers": [did]}).check(raw, call())
    assert (decision.reason, decision.detail) == expected
    assert decision.allowed is False


def test_a_credential_over_the_size_cap_is_refused_before_parsing():
    did, signer = identity()
    g = guard({"issuers": [did]}, credential={"maxBytes": 1024})
    padded = signer.sign({"action": "read_events", "target": TARGET, "resource": "calendar/work"})
    padded["padding"] = "x" * 2000
    for sent in (json.dumps(padded), padded):  # as text, and as the object itself
        decision = g.check(sent, call())
        assert (decision.reason, decision.detail) == (
            "credential not readable",
            "credential too large",
        )


def test_deeply_nested_dict_credentials_are_refused_cleanly():
    did, _ = identity()
    deep: dict = {}
    node = deep
    for _ in range(300):
        node["a"] = {}
        node = node["a"]
    decision = guard({"issuers": [did]}).check(deep, call())
    assert (decision.reason, decision.detail) == ("credential not readable", "nested too deeply")


# ---------------------------------------------------------------------------
# Step 2: the claimed issuer, before anything is fetched
# ---------------------------------------------------------------------------


def test_an_untrusted_issuer_is_refused_with_its_did_and_nothing_fetched():
    w = World()
    stranger_did, stranger = identity()
    g = w.guard()
    decision = g.check(signed(stranger), call())
    assert (decision.reason, decision.detail) == (
        "untrusted issuer",
        f"{stranger_did}, with no grant from a trusted root",
    )
    assert w.fetches == 0


def test_an_unprintable_or_long_issuer_is_not_echoed():
    did, signer = identity()
    g = guard({"issuers": [did]})
    for claimed in ("did:web:evil\n.example", "did:web:" + "a" * 300):
        cred = signer.sign({"action": "read_events", "target": TARGET, "resource": "calendar/work"})
        cred["issuer"] = claimed
        decision = g.check(cred, call())
        assert decision.reason == "untrusted issuer" and decision.detail is None


def test_a_forged_signature_from_a_trusted_issuer_is_refused():
    did, signer = identity()
    cred = json.loads(signed(signer))
    cred["proof"]["proofValue"] = "z" + "1" * 86
    decision = guard({"issuers": [did]}).check(cred, call())
    assert (decision.reason, decision.detail) == (
        "credential did not verify",
        "signature, issuer binding, or validity window failed",
    )


def test_another_key_claiming_a_pinned_issuer_is_refused():
    pinned_did, pinned = identity("agents.acme.example")
    _, impostor = identity("agents.acme.example")
    g = guard({"keys": {pinned_did: pinned.get_public_key_multikey()}})
    decision = g.check(signed(impostor), call())
    assert decision.reason == "credential did not verify"
    assert g.check(signed(pinned), call()).allowed


def test_a_pinned_did_web_is_never_fetched(monkeypatch):
    from vouch.did import web as did_web

    def no_fetch(*a, **k):
        raise AssertionError("a pinned DID was fetched")

    monkeypatch.setattr(did_web, "resolve_did_web_sync", no_fetch)
    did, signer = identity("pinned.example")
    g = guard({"keys": {did: signer.get_public_key_multikey()}})
    assert g.check(signed(signer), call()).allowed


def test_allow_any_issuer_accepts_a_fresh_did_key():
    did, signer = identity()
    assert guard({"allowAnyIssuer": True}).check(signed(signer), call()).allowed
    listed = guard({"allowAnyIssuer": True, "issuers": ["did:web:other.example"]})
    assert listed.check(signed(signer), call()).allowed


# ---------------------------------------------------------------------------
# Step 3: the intent is exactly this call
# ---------------------------------------------------------------------------


def test_a_credential_for_another_resource_is_refused_and_not_used_up():
    did, signer = identity()
    g = guard({"issuers": [did]})
    cred = signed(signer, resource="calendar/work")
    decision = g.check(cred, call(resource="calendar/home"))
    assert (decision.reason, decision.detail) == (
        "credential does not match request",
        "intent.resource does not match these arguments",
    )
    assert g.check(cred, call(resource="calendar/work")).allowed


def test_a_credential_for_another_action_names_both_bounded():
    did, signer = identity()
    g = guard({"issuers": [did]})
    decision = g.check(signed(signer, action="x" * 200), call())
    assert decision.reason == "credential does not match request"
    assert decision.detail.startswith("intent.action is 'xxx") and decision.detail.endswith(
        "called 'read_events'"
    )
    assert len(decision.detail) < 140


def test_a_credential_for_another_target_says_which_target_this_is():
    did, signer = identity()
    decision = guard({"issuers": [did]}).check(signed(signer, target="mail"), call())
    assert decision.detail == "intent.target is 'mail', this server is 'calendar'"


def test_the_call_can_name_its_own_target():
    did, signer = identity()
    g = guard({"issuers": [did]})
    assert g.check(signed(signer, target="other"), call(target="other")).allowed


def test_a_delegation_grant_is_not_a_call_credential():
    w = World()
    g = w.guard()
    decision = g.check(w.grant, call())
    assert decision.reason == "untrusted issuer" or decision.detail == (
        "a delegation grant is not a call credential"
    )
    company_only = Guard(
        policy({"issuers": [w.company_did]}, [allow_all()], checks={"revocation": False}),
        replay_store=MemoryReplayStore(),
    )
    decision = company_only.check(w.grant, call())
    assert (decision.reason, decision.detail) == (
        "credential does not match request",
        "a delegation grant is not a call credential",
    )


def test_arguments_that_cannot_be_canonicalized_get_a_fixed_detail_and_no_leak(caplog):
    did, signer = identity()
    g = guard({"issuers": [did]})

    class Secret:
        def __repr__(self):
            return "Secret(account=99-1234)"

    try:
        call_resource({"to": Secret()})
    except Exception as exc:  # noqa: BLE001
        error = type(exc).__name__
    with caplog.at_level(logging.WARNING, logger="vouch.guard"):
        decision = g.check(signed(signer), Call("pay", "", resource_error=error))
    assert (decision.reason, decision.detail) == (
        "credential does not match request",
        "arguments cannot be canonicalized",
    )
    assert "1234" not in json.dumps(decision.refusal("pay")) and "1234" not in caplog.text


# ---------------------------------------------------------------------------
# Step 4: the lifetime cap and the chain rules
# ---------------------------------------------------------------------------


def test_a_long_lived_credential_is_refused_and_not_used_up():
    did, signer = identity()
    store = MemoryReplayStore()
    g = guard({"issuers": [did]}, store=store)
    long_lived = signed(signer, valid_seconds=20 * 3600)
    decision = g.check(long_lived, call())
    assert (decision.reason, decision.detail) == (
        "credential did not verify",
        "validity window is longer than this server accepts",
    )
    roomy = guard({"issuers": [did]}, store=store, credential={"maxLifetime": "12h"})
    assert roomy.check(signed(signer, valid_seconds=11 * 3600), call()).allowed


def test_with_roots_set_a_chain_is_required_and_dropping_it_does_not_escape_a_revoked_grant():
    w = World()
    g = w.guard()
    decision = g.check(w.call("read_events", "work", chain=False), call())
    assert (decision.reason, decision.detail) == (
        "credential did not verify",
        "delegation chain required",
    )
    w.revoke()
    assert (
        g.check(w.call("read_events", "work", chain=False), call()).detail
        == "delegation chain required"
    )
    assert g.check(w.call("read_events", "work"), call()).reason == "grant revoked"


def test_with_roots_set_and_the_chain_optional_only_a_root_may_skip_it():
    w = World()
    g = Guard(
        policy(
            {"issuers": [w.agent_did, w.company_did], "roots": [w.company_did]},
            [allow_all()],
            checks={"revocation": False, "chain": "optional"},
        ),
        replay_store=MemoryReplayStore(),
    )
    for _ in range(2):
        decision = g.check(w.call("read_events", "work", chain=False), call())
        assert decision.detail == "delegation chain required"
    root_call = json.dumps(
        w.company.sign({"action": "read_events", "target": TARGET, "resource": "calendar/work"})
    )
    assert g.check(root_call, call()).allowed
    assert g.check(w.call("read_events", "work"), call()).allowed


def test_a_root_may_sign_a_call_itself():
    w = World()
    g = Guard(
        policy(
            {"roots": [w.company_did]},
            [allow_all()],
            checks={"revocation": False, "chain": "optional"},
        ),
        replay_store=MemoryReplayStore(),
    )
    cred = json.dumps(
        w.company.sign({"action": "read_events", "target": TARGET, "resource": "calendar/work"})
    )
    assert g.check(cred, call()).allowed


def test_with_roots_an_unlisted_agent_with_a_chain_from_a_root_is_accepted_within_its_grant():
    """Owner decision: roots set means delegates are accepted; rules still apply."""
    w = World()
    g = Guard(
        policy({"roots": [w.company_did]}, [allow_all()], checks={"revocation": False}),
        replay_store=MemoryReplayStore(),
    )
    assert g.check(w.call("read_events", "work"), call()).allowed
    # Outside the grant: the chain does not verify.
    decision = g.check(w.call("read_events", "home"), call(resource="calendar/home"))
    assert (decision.reason, decision.detail) == (
        "credential did not verify",
        "scope exceeds the delegating grant",
    )
    # And the rules still apply to a delegate.
    narrow = Guard(
        policy(
            {"roots": [w.company_did]},
            [{"did": "*", "allow": [{"action": "add_event", "resource": "**"}]}],
            checks={"revocation": False},
        ),
        replay_store=MemoryReplayStore(),
    )
    assert narrow.check(w.call("read_events", "work"), call()).reason == "no matching rule"


def test_delegates_can_be_turned_off_and_without_roots_issuers_must_be_listed():
    w = World()
    closed = Guard(
        policy(
            {"roots": [w.company_did], "acceptDelegates": False},
            [allow_all()],
            checks={"revocation": False},
        ),
        replay_store=MemoryReplayStore(),
    )
    assert closed.check(w.call("read_events", "work"), call()).reason == "untrusted issuer"
    no_roots = guard({"issuers": [w.company_did]})
    assert no_roots.check(w.call("read_events", "work"), call()).reason == "untrusted issuer"


def test_a_chain_from_somewhere_else_is_not_trusted():
    w = World()
    other_did, _ = identity()
    g = Guard(
        policy(
            {"issuers": [w.agent_did], "roots": [other_did]},
            [allow_all()],
            checks={"revocation": False},
        ),
        replay_store=MemoryReplayStore(),
    )
    decision = g.check(w.call("read_events", "work"), call())
    assert (decision.reason, decision.detail) == (
        "credential did not verify",
        "delegation chain is not trusted",
    )


def test_without_roots_the_listed_issuers_are_the_chain_roots():
    w = World()
    g = guard({"issuers": [w.agent_did, w.company_did]})
    assert g.check(w.call("read_events", "work"), call()).allowed


# ---------------------------------------------------------------------------
# Step 5: the rules before verification (D4)
# ---------------------------------------------------------------------------


def test_a_genuine_credential_gets_the_rules_reason_and_is_not_used_up():
    did, signer = identity()
    g = guard(
        {"issuers": [did]},
        rules=[{"did": did, "allow": [{"action": "read_events", "resource": "calendar/work"}]}],
    )
    cred = signed(signer, action="read_events", resource="calendar/home")
    decision = g.check(cred, call(resource="calendar/home"))
    assert decision.reason == "resource outside scope"
    assert decision.passport is not None
    # Not used up: the same credential is still refused for the rules, not as a replay.
    assert g.check(cred, call(resource="calendar/home")).reason == "resource outside scope"


def test_a_credential_that_does_not_verify_learns_nothing_about_the_rules(caplog):
    did, signer = identity()
    g = guard(
        {"issuers": [did]},
        rules=[{"did": did, "allow": [{"action": "pay", "resource": "invoices/**"}]}],
    )

    def bad(action, resource):
        cred = signer.sign({"action": action, "target": TARGET, "resource": resource})
        cred["proof"]["proofValue"] = "z" + "1" * 86
        return cred

    seen = set()
    with caplog.at_level(logging.WARNING, logger="vouch.guard"):
        for action, resource in (
            ("pay", "invoices/9"),
            ("pay", "payroll/9"),
            ("refund", "invoices/9"),
        ):
            d = g.check(bad(action, resource), Call(action, resource))
            seen.add((d.reason, d.detail))
    assert seen == {
        ("credential did not verify", "signature, issuer binding, or validity window failed")
    }
    assert "rules before verification" in caplog.text


@pytest.mark.parametrize(
    "rules, reason",
    [
        (
            [{"did": "did:key:z6MkOther", "allow": [{"action": "*", "resource": "**"}]}],
            "unknown did",
        ),
        ([{"did": "*", "allow": [{"action": "other", "resource": "**"}]}], "no matching rule"),
        (
            [{"did": "*", "allow": [{"action": "read_events", "resource": "x/**"}]}],
            "resource outside scope",
        ),
    ],
)
def test_rules_reasons_reach_the_caller(rules, reason):
    did, signer = identity()
    assert guard({"issuers": [did]}, rules=rules).check(signed(signer), call()).reason == reason


def test_a_traversal_resource_is_invalid():
    did, signer = identity()
    g = guard({"issuers": [did]})
    decision = g.check(
        signed(signer, resource="../../etc/passwd"), call(resource="../../etc/passwd")
    )
    assert decision.reason == "invalid resource"


# ---------------------------------------------------------------------------
# Step 6: verification and revocation
# ---------------------------------------------------------------------------


def test_revocation_reasons_for_the_grant():
    w = World()
    g = w.guard()
    assert g.check(w.call("read_events", "work"), call()).allowed
    w.revoke()
    assert g.check(w.call("read_events", "work"), call()).reason == "grant revoked"


def test_an_unreadable_status_list_is_unavailable_and_the_error_is_not_echoed():
    w = World()
    w.fetch_error = RuntimeError("https://internal.example/secret-path 500")
    decision = w.guard().check(w.call("read_events", "work"), call())
    assert decision.reason == "grant status unavailable"
    assert "secret-path" not in json.dumps(decision.refusal("t"))


def test_an_unsigned_or_foreign_status_list_is_refused():
    w = World()
    forger_did, forger = identity()
    w.published = forger.sign_status_list(w.status)
    assert (
        w.guard().check(w.call("read_events", "work"), call()).reason == "grant status unavailable"
    )


def test_revocation_off_skips_the_fetch():
    w = World()
    assert w.guard(revocation=False).check(w.call("read_events", "work"), call()).allowed
    assert w.fetches == 0


def test_a_status_list_older_than_the_tier_allows_is_unavailable():
    from datetime import datetime, timedelta, timezone

    w = World()
    old = datetime.now(timezone.utc) - timedelta(days=2)
    w.published = (
        w.company.sign_status_list(w.status, valid_from=old) if _takes_valid_from(w) else None
    )
    if w.published is None:
        pytest.skip("sign_status_list takes no validFrom here")
    g = Guard(
        policy(
            {"issuers": [w.agent_did], "roots": [w.company_did]},
            [{"did": "*", "allow": [{"action": "*", "resource": "**", "tier": "sensitive"}]}],
        ),
        replay_store=MemoryReplayStore(),
        status_fetch=w.fetch,
    )
    assert g.check(w.call("read_events", "work"), call()).reason == "grant status unavailable"
    routine = w.guard()
    assert routine.check(w.call("read_events", "work"), call()).allowed


def _takes_valid_from(w):
    import inspect

    return "valid_from" in inspect.signature(w.company.sign_status_list).parameters


def test_fetch_hosts_refuse_a_did_web_elsewhere_before_fetching(monkeypatch):
    from vouch.did import web as did_web

    def no_fetch(*a, **k):
        raise AssertionError("fetched a host outside fetchHosts")

    monkeypatch.setattr(did_web, "resolve_did_web_sync", no_fetch)
    g = guard({"allowAnyIssuer": True}, network={"fetchHosts": ["agents.acme.com"]})
    _, signer = identity("evil.example")
    decision = g.check(signed(signer), call())
    assert decision.reason == "credential did not verify"


def _did_web_document(did, signer):
    from vouch.did import web as did_web

    return did_web.DIDDocument.from_json(
        {
            "@context": ["https://www.w3.org/ns/did/v1", "https://w3id.org/security/multikey/v1"],
            "id": did,
            "verificationMethod": [
                {
                    "id": did + "#key-1",
                    "type": "Multikey",
                    "controller": did,
                    "publicKeyMultibase": signer.get_public_key_multikey(),
                }
            ],
            "assertionMethod": [did + "#key-1"],
        }
    )


@pytest.mark.parametrize(
    "domain", ["attacker.acme.com", "acme.com%3A8443", "deep.attacker.acme.com"]
)
def test_fetch_hosts_names_hosts_exactly_not_their_parent_domain(monkeypatch, domain):
    from vouch.did import web as did_web

    def no_fetch(*a, **k):
        raise AssertionError("fetched a host outside fetchHosts")

    monkeypatch.setattr(did_web, "resolve_did_web_sync", no_fetch)
    g = guard({"allowAnyIssuer": True}, network={"fetchHosts": ["acme.com"]})
    _, signer = identity(domain)
    decision = g.check(signed(signer), call())
    assert (decision.reason, decision.note) == (
        "credential did not verify",
        "host not in fetchHosts",
    )


def test_fetch_hosts_accepts_a_listed_subdomain_and_a_listed_port(monkeypatch):
    from vouch.did import web as did_web

    signers = {}
    monkeypatch.setattr(
        did_web,
        "resolve_did_web_sync",
        lambda did, *a, **k: _did_web_document(did, signers[did]),
    )
    for domain, listed in (
        ("auth.acme.com", "auth.acme.com"),
        ("acme.com%3A8443", "acme.com:8443"),
    ):
        did, signer = identity(domain)
        signers[did] = signer
        g = guard({"allowAnyIssuer": True}, network={"fetchHosts": [listed]})
        assert g.check(signed(signer), call()).allowed, domain


HTTPS_ONLY = "a status list URL is https with no user name or password"
NOT_LISTED = "the status list host is not in network.fetchHosts"
NO_AGE = "the status list has no validFrom, so its age is not known"


def _asked_for_the_list_at(url, network=None, note=None):
    """What a guard whose policy lists status.acme.com asked for."""
    asked = []

    def fetch(u):
        asked.append(u)
        return {}

    did, signer = identity()
    g = guard(
        {"issuers": [did]},
        status_fetch=fetch,
        network={"fetchHosts": ["status.acme.com"]} if network is None else network,
        checks={"revocation": True},
    )
    entry = {
        "type": "BitstringStatusListEntry",
        "statusPurpose": "revocation",
        "statusListIndex": "3",
        "statusListCredential": url,
    }
    decision = g.check(signed(signer, credential_status=entry), call())
    assert decision.reason == "revocation status unavailable"
    # The log says why; the caller is not told.
    assert decision.note == (NO_AGE if asked else note)
    assert decision.detail is None
    return asked


@pytest.mark.parametrize(
    "url", ["https://status.acme.com:8443/list", "https://x.status.acme.com/list"]
)
def test_a_status_list_on_an_unlisted_port_is_not_fetched(url):
    assert _asked_for_the_list_at(url, note=NOT_LISTED) == []
    listed = "https://status.acme.com/list"
    assert _asked_for_the_list_at(listed) == [listed]


def _sealed_call(signer, executed, deposited_at, escrow):
    """A call credential carrying its justification block and, with
    ``deposited_at``, the escrow's receipt for it."""
    from vouch.profiles.reasoning import (
        build_justification,
        justification_digest,
        sign_reasoned_action,
    )
    from vouch.crypto import data_integrity

    intent = {"action": "read_events", "target": TARGET, "resource": "calendar/work"}
    justification = build_justification(
        intent, [{"type": "note", "text": "the user asked"}], commitment_level=4
    )
    receipt = None
    if deposited_at is not None:
        receipt = escrow.deposit(
            agent_did=signer.get_did(),
            committed_digest=justification_digest(justification),
            deposited_at=deposited_at,
        )
    reasoned = sign_reasoned_action(
        signer,
        intent=intent,
        justification=justification,
        escrow_receipt=receipt,
        valid_from=executed,
        sealed_at=deposited_at,
    )
    credential = signer.sign(intent, valid_from=executed, valid_seconds=300)
    body = {k: v for k, v in credential.items() if k != "proof"}
    body["credentialSubject"]["justification"] = reasoned["credentialSubject"]["justification"]
    body["proof"] = data_integrity.build_proof(
        body, signer._raw_priv, signer.verification_method_id()
    )
    return body


@pytest.mark.parametrize(
    "named_by", ["its key", "a pin", "its receipt", "nobody", "a damaged list"]
)
def test_an_escrow_this_server_revoked_is_no_witness(tmp_path, named_by):
    from datetime import datetime, timedelta, timezone

    from vouch import Signer, generate_identity
    from vouch.policy import load_policy
    from vouch.profiles.reasoning import LocalEscrow

    did, signer = identity()
    escrow_did, escrow_signer = identity()
    escrow_key = escrow_signer.get_public_key_multikey()
    if named_by == "its receipt":  # the policy says nothing about it
        escrow_signer = Signer(generate_identity().private_key_jwk, "did:web:Witness.example")
        escrow_key = escrow_signer.get_public_key_multikey()
    executed = datetime.now(timezone.utc).replace(microsecond=0)
    entries = {
        "its key": [{"did": escrow_did}],
        "a pin": [{"did": "did:web:Escrow.example"}],
        "its receipt": [{"did": "did:web:witness.example"}],
    }
    revoked = {"version": 1, "revoked": entries.get(named_by, [])}
    written = {
        "version": 1,
        "target": "calendar",
        "trust": {"issuers": [did], "keys": {"did:web:escrow.example": escrow_key}},
        "checks": {"revocation": False},
        "freshness": {"tiers": {"critical": {"intentSealMaxAge": "60s"}}},
        "rules": [{"did": "*", "allow": [{"action": "*", "target": "*", "resource": "**"}]}],
    }
    for name, text in (("vouch-policy.json", written), ("vouch-revoked.json", revoked)):
        (tmp_path / name).write_text(json.dumps(text))
        (tmp_path / name).chmod(0o600)
    g = Guard(
        load_policy(str(tmp_path / "vouch-policy.json"), env={}),
        replay_store=MemoryReplayStore(),
        clock=lambda: executed + timedelta(seconds=1),
        escrow_key=escrow_key,
    )
    sealed = _sealed_call(
        signer, executed, executed - timedelta(seconds=10), LocalEscrow(escrow_signer)
    )
    if named_by == "a damaged list":
        (tmp_path / "vouch-revoked.json").write_text("{")
        assert not g.check(sealed, call(tier="critical")).allowed
        return
    decision = g.check(sealed, call(tier="critical"))
    if named_by == "nobody":
        assert decision.allowed, decision
    else:
        assert (decision.reason, decision.note) == ("intent not fresh", "escrow_revoked")


def test_a_tier_with_an_intent_seal_age_needs_a_fresh_escrowed_seal():
    from datetime import datetime, timedelta, timezone

    from vouch.profiles.reasoning import LocalEscrow

    did, signer = identity()
    _, escrow_signer = identity()
    escrow = LocalEscrow(escrow_signer)
    escrow_key = escrow_signer.get_public_key_multikey()
    executed = datetime.now(timezone.utc).replace(microsecond=0)

    def checked(cred, seal="60s", **options):
        tiers = {"critical": {} if seal is None else {"intentSealMaxAge": seal}}
        g = Guard(
            policy(
                {"issuers": [did]},
                [allow_all()],
                checks={"revocation": False},
                freshness={"tiers": tiers},
            ),
            replay_store=MemoryReplayStore(),
            clock=lambda: executed + timedelta(seconds=1),
            **options,
        )
        return g.check(cred, call(tier="critical"))

    fresh = executed - timedelta(seconds=10)
    stale = executed - timedelta(seconds=120)
    # No seal age on the tier: nothing is asked.
    assert checked(_sealed_call(signer, executed, None, escrow), seal=None).allowed
    cases = [
        (
            _sealed_call(signer, executed, None, escrow),
            {"escrow_key": escrow_key},
            "intent_seal_missing",
        ),
        (_sealed_call(signer, executed, fresh, escrow), {}, "escrow_receipt_invalid"),
        (
            _sealed_call(signer, executed, stale, escrow),
            {"escrow_key": escrow_key},
            "intent_seal_expired",
        ),
        (
            _sealed_call(signer, executed, fresh, escrow),
            {
                "escrow_key": escrow_key,
                "last_pulse": lambda issuer: (executed - timedelta(seconds=5)).strftime(
                    "%Y-%m-%dT%H:%M:%SZ"
                ),
            },
            "intent_seal_stale",
        ),
    ]
    for cred, options, note in cases:
        d = checked(cred, **options)
        assert (d.allowed, d.reason) == (False, "intent not fresh"), (note, d)
        assert d.note.startswith(note), (note, d.note)
    assert checked(_sealed_call(signer, executed, fresh, escrow), escrow_key=escrow_key).allowed


def test_no_tier_asks_for_an_intent_seal_unless_the_policy_says_so():
    p = policy({"allowAnyIssuer": True}, [allow_all()])
    for name in ("routine", "sensitive", "critical"):
        assert p.freshness.tier(name).intent_seal_max_age is None


def test_an_internal_failure_is_a_fixed_refusal_with_only_the_type_logged(monkeypatch, caplog):
    did, signer = identity()
    g = guard({"issuers": [did]})

    def boom(*a, **k):
        raise RuntimeError("secret detail")

    monkeypatch.setattr(g, "_decide", boom)
    with caplog.at_level(logging.WARNING, logger="vouch.guard"):
        decision = g.check(signed(signer), call())
    assert (decision.reason, decision.detail) == (
        "credential did not verify",
        "signature, issuer binding, or validity window failed",
    )
    assert "RuntimeError" in caplog.text and "secret detail" not in caplog.text


# ---------------------------------------------------------------------------
# Step 9: mark it used, last
# ---------------------------------------------------------------------------


def test_a_credential_is_accepted_once():
    did, signer = identity()
    g = guard({"issuers": [did]})
    cred = signed(signer)
    assert g.check(cred, call()).allowed
    assert g.check(cred, call()).reason == "credential already used"


def test_two_racing_presentations_get_one_allow():
    did, signer = identity()
    g = guard({"issuers": [did]})
    cred = signed(signer)
    results = []
    barrier = threading.Barrier(8)

    def go():
        barrier.wait()
        results.append(g.check(cred, call()).allowed)

    threads = [threading.Thread(target=go) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert results.count(True) == 1


def test_a_replay_store_that_cannot_answer_says_so():
    class Broken:
        def check_and_mark_sync(self, *a, **k):
            raise ConnectionError("down")

    did, signer = identity()
    decision = guard({"issuers": [did]}, store=Broken()).check(signed(signer), call())
    assert (decision.reason, decision.detail) == (
        "credential did not verify",
        "replay store unavailable",
    )


def test_refusals_never_use_the_credential_up():
    """Every refusal before step 9 leaves the credential usable."""
    did, signer = identity()
    store = MemoryReplayStore()
    strict = guard(
        {"issuers": [did]},
        rules=[{"did": "*", "allow": [{"action": "add_event", "resource": "**"}]}],
        store=store,
    )
    open_ = guard({"issuers": [did]}, store=store)
    cred = signed(signer)
    assert strict.check(cred, call()).reason == "no matching rule"
    assert open_.check(cred, call(resource="other")).reason == "credential does not match request"
    assert open_.check(cred, call()).allowed


def test_a_card_style_call_is_not_marked():
    did, signer = identity()
    g = guard({"issuers": [did]})
    cred = signed(signer, valid_seconds=7 * 86400)
    for _ in range(3):
        assert g.check(cred, call(consume=False)).allowed
    assert g.check(cred, call()).detail == "validity window is longer than this server accepts"


# ---------------------------------------------------------------------------
# The log line and the vocabulary
# ---------------------------------------------------------------------------


def test_every_decision_is_logged_once_without_argument_values(caplog):
    did, signer = identity()
    g = guard({"issuers": [did]})
    with caplog.at_level(logging.INFO, logger="vouch.guard"):
        g.check(
            signed(signer), Call("read_events", "calendar/work", log_resource="args=sha256:abc")
        )
        g.check(None, Call("read_events", "calendar/work", log_resource="args=sha256:abc"))
    lines = [r for r in caplog.records if r.name == "vouch.guard"]
    assert [r.levelno for r in lines] == [logging.INFO, logging.WARNING]
    assert lines[0].getMessage().startswith("ALLOW")
    assert "DENY" in lines[1].getMessage() and "no credential" in lines[1].getMessage()


def test_refusal_payload_shape():
    from vouch._help import help_for

    did, _ = identity()
    decision = guard({"issuers": [did]}).check("nope", call())
    assert decision.refusal("t") == {
        "error": "refused",
        "reason": "credential not readable",
        "tool": "t",
        "detail": "not valid JSON",
        "help": help_for("credential not readable", "not valid JSON"),
    }
    assert guard({"issuers": [did]}).check(None, call()).refusal("t") == {
        "error": "refused",
        "reason": "no credential",
        "tool": "t",
        "help": help_for("no credential"),
    }


def test_the_vocabulary_matches_the_typescript_engine():
    from pathlib import Path

    src = Path(__file__).resolve().parents[1] / "packages/sdk-ts/src"
    # The rules' reasons live in policy/rules.ts, and the audit reason in
    # guard/audit.ts, which the engine imports.
    ts = "".join(
        (src / f).read_text() for f in ("guard/engine.ts", "policy/rules.ts", "guard/audit.ts")
    )
    for reason in REASONS:
        assert f"'{reason}'" in ts, reason


# ---------------------------------------------------------------------------
# Busy limits (async checks only)
# ---------------------------------------------------------------------------


def test_busy_limits_refuse_at_once_past_max_pending(monkeypatch):
    did, signer = identity()
    g = guard({"allowAnyIssuer": True}, network={"maxPending": 1, "workers": 2})
    gate = threading.Event()
    real = g.check

    def slow(credential, c):
        gate.wait(5)
        return real(credential, c)

    monkeypatch.setattr(g, "check", slow)

    async def run():
        first = asyncio.ensure_future(g.acheck(signed(signer), call()))
        await asyncio.sleep(0.05)
        second = await g.acheck(signed(signer, resource="calendar/x"), call(resource="calendar/x"))
        gate.set()
        return await first, second

    first, second = asyncio.run(run())
    assert first.allowed
    assert second.reason == "too many credential checks in progress"


def test_one_did_web_host_cannot_take_every_slot(monkeypatch):
    g = guard(
        {"allowAnyIssuer": True}, network={"maxPending": 8, "workers": 2, "maxPendingPerHost": 1}
    )
    gate = threading.Event()

    def slow(credential, c):
        gate.wait(5)
        from vouch.guard import Decision

        return Decision(False, "credential did not verify")

    monkeypatch.setattr(g, "check", slow)
    _, a = identity("a.slow.example")
    _, b = identity("b.slow.example")
    _, key_signer = identity()

    async def run():
        first = asyncio.ensure_future(g.acheck(signed(a), call()))
        await asyncio.sleep(0.05)
        same_group = await g.acheck(signed(b), call())
        gate.set()
        await first
        return same_group

    same_group = asyncio.run(run())
    assert same_group.reason == "too many credential checks in progress for this issuer"


def test_async_checks_run_on_the_guards_own_pool():
    did, signer = identity()
    g = guard({"issuers": [did]})
    names = []
    real = g.check

    def spy(credential, c):
        names.append(threading.current_thread().name)
        return real(credential, c)

    g.check = spy  # type: ignore[assignment]
    assert asyncio.run(g.acheck(signed(signer), call())).allowed
    assert names and names[0].startswith("vouch-guard")


# ---------------------------------------------------------------------------
# N3: named roots mean a chain-less credential only from a root, everywhere
# ---------------------------------------------------------------------------


def test_vouch_verify_with_roots_refuses_a_chainless_non_root():
    import vouch

    w = World()
    cred = json.loads(w.call("read_events", "work", chain=False))
    ok, _ = vouch.verify(cred, trusted_root=[w.company_did], replay_store=False)
    assert ok is False
    assert vouch.verify(cred, trusted_root=[w.company_did], replay_store=False).reason == (
        "delegation_chain_required"
    )
    root = w.company.sign({"action": "a", "target": "t", "resource": "r"})
    assert vouch.verify(root, trusted_root=[w.company_did], replay_store=False)[0] is True
    # Without roots named, a chain-less did:key credential verifies once its
    # key is pinned, and is refused when nothing names it.
    assert vouch.verify(cred, replay_store=False).reason == REASON_UNPINNED_DID_KEY
    pinned = vouch.verify(
        cred, key_resolver={w.agent_did: w.agent.get_public_key_multikey()}.get, replay_store=False
    )
    assert pinned[0] is True


def test_time_is_not_wasted_on_a_clockless_guard():
    did, signer = identity()
    start = time.monotonic()
    guard({"issuers": [did]}).check(signed(signer), call())
    assert time.monotonic() - start < 5


# ---------------------------------------------------------------------------
# What a guard fetches (ported from the web gate suite)
# ---------------------------------------------------------------------------


@pytest.fixture
def did_web_docs(monkeypatch):
    import vouch.did.web as did_web
    from vouch.tools.onboard import _ed25519_did_document

    docs = {}
    fetched = []

    def fake_resolve(did, timeout=10.0, verify_ssl=True):
        fetched.append(did)
        if did not in docs:
            raise ValueError("no DID document")
        return did_web.DIDDocument.from_json(docs[did])

    monkeypatch.setattr(did_web, "resolve_did_web_sync", fake_resolve)

    def serve(did, public_key_jwk):
        docs[did] = _ed25519_did_document(did, public_key_jwk)

    return serve, fetched


def _web_signer(did):
    from vouch import Signer
    from vouch.keys import generate_identity

    kp = generate_identity()
    return Signer(private_key=kp.private_key_jwk, did=did), kp


def _delegated(root_signer, agent_signer):
    intent = {"action": "read_events", "target": TARGET, "resource": "calendar/work"}
    grant = root_signer.sign(intent={**intent, "delegatee": agent_signer.did}, valid_seconds=3600)
    return json.dumps(agent_signer.sign(intent=intent, parent_credential=grant))


def test_a_pinned_root_checks_its_grants_with_the_pinned_key(did_web_docs):
    serve, fetched = did_web_docs
    real, real_kp = _web_signer("did:web:acme.com")
    other, other_kp = _web_signer("did:web:acme.com")
    _, agent = identity()
    serve("did:web:acme.com", other_kp.public_key_jwk)  # the document lists another key
    g = guard(
        {
            "roots": ["did:web:acme.com"],
            "keys": {"did:web:acme.com": real.get_public_key_multikey()},
        }
    )
    # The pinned key decides; the document is still read for the
    # post-quantum keys it publishes, and its other Ed25519 key is ignored.
    assert g.check(_delegated(other, agent), call()).allowed is False
    assert g.check(_delegated(real, agent), call()).allowed is True


def test_a_roots_guard_fetches_nothing_for_an_issuer_it_does_not_trust(did_web_docs):
    serve, fetched = did_web_docs
    outsider, kp = _web_signer("did:web:outsider.example")
    serve("did:web:outsider.example", kp.public_key_jwk)
    g = guard({"roots": ["did:web:acme.com"]})
    assert g.check(signed(outsider), call()).allowed is False
    only_acme = guard({"issuers": ["did:web:acme.com"]})
    assert only_acme.check(signed(outsider), call()).reason == "untrusted issuer"
    assert fetched == []


def test_a_chain_is_checked_from_its_root_before_the_delegate_is_resolved(did_web_docs):
    serve, fetched = did_web_docs
    real_root, root_kp = _web_signer("did:web:acme.com")
    wrong_root, _ = _web_signer("did:web:acme.com")
    agent, agent_kp = _web_signer("did:web:agent.example")
    serve("did:web:acme.com", root_kp.public_key_jwk)
    serve("did:web:agent.example", agent_kp.public_key_jwk)
    g = guard({"roots": ["did:web:acme.com"]})
    assert g.check(_delegated(wrong_root, agent), call()).allowed is False
    assert set(fetched) == {"did:web:acme.com"}
    fetched.clear()
    fresh = guard({"roots": ["did:web:acme.com"]})
    assert fresh.check(_delegated(real_root, agent), call()).allowed is True
    assert fetched == ["did:web:acme.com", "did:web:agent.example"]


def test_required_chain_applies_to_a_root_too():
    w = World()
    g = Guard(
        policy(
            {"roots": [w.company_did]},
            [allow_all()],
            checks={"revocation": False, "chain": "required"},
        ),
        replay_store=MemoryReplayStore(),
    )
    cred = json.dumps(
        w.company.sign({"action": "read_events", "target": TARGET, "resource": "calendar/work"})
    )
    assert g.check(cred, call()).detail == "delegation chain required"


@pytest.mark.parametrize(
    "url",
    [
        "http://status.acme.com/list",
        "HTTP://status.acme.com/list",
        "https://user@status.acme.com/list",
        "https://user:secret@status.acme.com/list",
        "https://@status.acme.com/list",
        "https://status.acme.com\\@evil.example/list",
    ],
)
def test_a_status_list_url_must_be_https_with_no_user_name(url):
    assert _asked_for_the_list_at(url, note=HTTPS_ONLY) == []
    # Also when the policy lists no hosts and the guard has its own fetch.
    assert _asked_for_the_list_at(url, network={}, note=HTTPS_ONLY) == []


def test_the_log_blames_a_list_only_for_a_refusal_over_a_list():
    from datetime import datetime, timedelta, timezone

    from vouch.status.list import StatusList, build_status_list_entry

    did, signer = identity()
    new, old = "https://status.acme.com/new", "https://status.acme.com/old"
    lists = {url: StatusList(url, "revocation") for url in (new, old)}
    entries = [
        build_status_list_entry(status_list_credential=url, status_list_index=3) for url in lists
    ]
    published = {}

    def fetch(url):
        if url not in published:
            raise TimeoutError("no answer")
        return published[url]

    def decide(*credential_status):
        g = guard({"issuers": [did]}, status_fetch=fetch, checks={"revocation": True})
        decision = g.check(signed(signer, credential_status=list(credential_status)), call())
        assert not decision.allowed and decision.detail is None
        return decision.reason, decision.note

    unavailable = "revocation status unavailable"
    away = "the status list could not be fetched"
    assert decide(entries[0]) == ("revocation status unavailable", away)
    last_year = datetime.now(timezone.utc) - timedelta(days=365)
    published[old] = signer.sign_status_list(lists[old], valid_from=last_year)
    aged = "the status list is older than this tier accepts"
    assert decide(entries[1]) == ("revocation status unavailable", aged)
    # Revoked by the first list: the age of the second one is not why.
    lists[new].revoke(3)
    published[new] = signer.sign_status_list(lists[new])
    assert decide(*entries) == ("credential revoked", None)
    # A list of somebody else's, about the same entry.
    published[new] = identity()[1].sign_status_list(StatusList(new, "revocation"))
    unfit = (
        "the status list does not fit this credential: it has expired, its signature is wrong, "
        "or it is another list"
    )
    assert decide(entries[0]) == ("revocation status unavailable", unfit)
    # The first list takes all the time there is, so the second is not asked for.
    published[new] = signer.sign_status_list(StatusList(new, "revocation"))
    published[old] = signer.sign_status_list(lists[old])

    def slow(url):
        time.sleep(1.05)
        return published[url]

    def refused(**settings):
        g = guard({"issuers": [did]}, checks={"revocation": True}, **settings)
        decision = g.check(signed(signer, credential_status=entries), call())
        return decision.reason, decision.note

    assert refused(status_fetch=slow, network={"fetchBudget": "1s"}) == (unavailable, away)
    assert refused(network={"didResolution": False}) == (
        unavailable,
        "nothing fetches status lists here: give the guard a status_fetch function",
    )


def test_a_pinned_did_web_outside_fetch_hosts_is_never_fetched(did_web_docs):
    from vouch.status.list import build_status_list_entry

    serve, fetched = did_web_docs
    root, root_kp = _web_signer("did:web:unlisted.example")
    serve("did:web:unlisted.example", root_kp.public_key_jwk)
    _, agent = identity()
    intent = {"action": "read_events", "target": TARGET, "resource": "calendar/work"}
    grant = root.sign(
        intent={**intent, "delegatee": agent.did},
        valid_seconds=3600,
        credential_status=build_status_list_entry(
            status_list_credential="https://status.acme.com/list/1", status_list_index=0
        ),
    )
    leaf = json.dumps(agent.sign(intent=intent, parent_credential=grant))
    g = guard(
        {
            "roots": ["did:web:unlisted.example"],
            "keys": {"did:web:unlisted.example": root.get_public_key_multikey()},
        },
        status_fetch=lambda url: {},
        checks={"revocation": True},
        network={"didResolution": True, "fetchHosts": ["status.acme.com"]},
    )
    g.check(leaf, call())
    assert "did:web:unlisted.example" not in fetched


@pytest.mark.parametrize(
    "both, pinned, cause",
    [
        (True, False, "a proof whose key is not known"),
        (False, True, "a post-quantum proof is missing"),
    ],
)
def test_the_log_names_which_proof_of_a_grant_was_refused(caplog, both, pinned, cause):
    from vouch import Signer, generate_identity

    # The root holds its ML-DSA key: a key is never made up on the spot.
    root = Signer.from_keypair(generate_identity(post_quantum=True))
    _, agent = identity()
    sign = root.sign_post_quantum if both else root.sign
    grant = sign({"action": "read", "target": TARGET, "resource": "db", "delegatee": agent.did})
    trust = {"roots": [root.did]}
    if pinned:
        trust["keys"] = {
            root.did: {
                "ed25519": root.get_public_key_multikey(),
                "mldsa": root.public_key_mldsa_multikey(),
            }
        }
    g = guard(trust)
    cred = agent.sign(action="read", target=TARGET, resource="db/x", parent_credential=grant)
    with caplog.at_level(logging.WARNING, logger="vouch.guard"):
        decision = g.check(cred, Call(action="read", resource="db/x"))
    assert decision.reason == "credential did not verify"
    assert f"[{cause}]" in caplog.text
    # The caller learns nothing more than before.
    assert cause not in decision.refusal_text("read") and "proof" not in (decision.detail or "")
