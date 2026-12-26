"""An allow entry's ``except`` list: a fence that no other rule opens.

The shared vectors (test-vectors/policy-rules) decide the rules themselves.
These tests try to walk around a fence through everything built on them: the
guard with a real delegation chain, the signer, a grant that reaches into a
fence, a policy written back out, the command line, the starter gates of
``vouch onboard`` and ``vouch connect``'s notes.
"""

from __future__ import annotations

import json
import logging
import os
import shutil
import subprocess
import time
from pathlib import Path

import pytest

from _guard_kit import identity
from vouch import cli
from vouch._help import help_for
from vouch.guard import Call, Guard
from vouch.guard._resource import call_resource
from vouch.policy import Policy, load_policy
from vouch.policy.rules import (
    REASON_RESOURCE_OUTSIDE_SCOPE,
    STRICT_FORM,
    RuleSet,
    load_policy_rules,
    load_rules,
    strict_problem,
)
from vouch.replay import MemoryNonceTracker
from vouch.servers._signing_rules import rules_problem, signing_refusal

ROOT = Path(__file__).resolve().parents[1]
TARGET = "files"
FENCED = {"action": "read", "target": TARGET, "resource": "reports/**"}


def fenced(did, fence_id="root-fence", **extra):
    entry = {**FENCED, "id": fence_id, "except": ["reports/private/**"], **extra}
    return {"did": did, "allow": [entry]}


def read_all(did, rule_id="open", resource="reports/**"):
    return {"did": did, "allow": [{"id": rule_id, **FENCED, "resource": resource}]}


def guard_for(trust, rules):
    policy = Policy.from_dict(
        {
            "version": 1,
            "target": TARGET,
            "trust": trust,
            "checks": {"revocation": False},
            "rules": rules,
        },
        env={},
    )
    return Guard(policy, replay_store=MemoryNonceTracker())


def call(signer, resource, **extra):
    intent = {"action": "read", "target": TARGET, "resource": resource}
    return json.dumps(signer.sign(intent, valid_seconds=60, **extra))


def grant(giver, to, resource="reports", **extra):
    intent = {"action": "read", "target": TARGET, "resource": resource, "delegatee": to}
    return giver.sign(intent, valid_seconds=600, **extra)


# -- the guard, with a real chain ---------------------------------------------


@pytest.fixture
def world():
    root_did, root = identity()
    helper_did, helper = identity()
    rules = [fenced(root_did), read_all(helper_did, "helper")]
    return {
        "root_did": root_did,
        "root": root,
        "helper_did": helper_did,
        "helper": helper,
        "guard": guard_for({"roots": [root_did]}, rules),
        "grant": grant(root, helper_did),
    }


def test_the_roots_fence_holds_for_a_helper_whose_own_rules_are_broader(world, caplog):
    """Fenced Alice grants a helper; the helper reads the fenced path."""
    credential = call(world["helper"], "reports/private/q3", parent_credential=world["grant"])
    with caplog.at_level(logging.WARNING, logger="vouch.guard"):
        decision = world["guard"].check(credential, Call("read", "reports/private/q3"))
    assert not decision.allowed
    assert decision.reason == REASON_RESOURCE_OUTSIDE_SCOPE
    assert decision.detail is None
    # Only the server's log names the entry that fenced it.
    assert "root-fence" in caplog.text
    assert "root-fence" not in json.dumps(decision.refusal("read"))


def test_the_helper_still_reads_beside_the_fence(world):
    credential = call(world["helper"], "reports/public/q3", parent_credential=world["grant"])
    decision = world["guard"].check(credential, Call("read", "reports/public/q3"))
    assert decision.allowed and decision.rule_id == "helper"


def test_a_fence_in_the_middle_of_a_two_grant_chain_holds():
    root_did, root = identity()
    alice_did, alice = identity()
    helper_did, helper = identity()
    rules = [read_all(root_did, "root"), fenced(alice_did, "alice-fence"), read_all(helper_did)]
    g1 = grant(root, alice_did)
    g2 = grant(alice, helper_did, parent_credential=g1)
    guard = guard_for({"roots": [root_did]}, rules)
    inside = call(helper, "reports/private/x", parent_credential=[g1, g2])
    decision = guard.check(inside, Call("read", "reports/private/x"))
    assert (decision.allowed, decision.reason) == (False, REASON_RESOURCE_OUTSIDE_SCOPE)
    beside = call(helper, "reports/public/x", parent_credential=[g1, g2])
    assert guard.check(beside, Call("read", "reports/public/x")).allowed


def test_a_trusted_root_does_not_walk_past_a_fence_for_everyone():
    """The * block's fence holds for a root calling on its own."""
    root_did, root = identity()
    everyone = {
        "did": "*",
        "allow": [
            {"id": "vault", "action": "*", "target": "*", "resource": "**", "except": ["vault/**"]}
        ],
    }
    guard = guard_for({"roots": [root_did]}, [everyone, read_all(root_did, "root", "**")])
    decision = guard.check(call(root, "vault/keys"), Call("read", "vault/keys"))
    assert (decision.allowed, decision.reason) == (False, REASON_RESOURCE_OUTSIDE_SCOPE)
    assert guard.check(call(root, "public/x"), Call("read", "public/x")).allowed


def test_a_fenced_refusal_reads_exactly_like_any_outside_scope_refusal(world):
    """The caller cannot tell a fence from a path no rule allows."""
    helper, parent = world["helper"], world["grant"]
    # The helper's own rules allow reports/public alone; the root fences
    # reports/private.
    guard = guard_for(
        {"roots": [world["root_did"]]},
        [fenced(world["root_did"]), read_all(world["helper_did"], "helper", "reports/public/**")],
    )
    fenced_off = guard.check(
        call(helper, "reports/private/q3", parent_credential=parent),
        Call("read", "reports/private/q3"),
    )
    not_allowed = guard.check(
        call(helper, "reports/eu/q3", parent_credential=parent), Call("read", "reports/eu/q3")
    )
    assert not_allowed.reason == REASON_RESOURCE_OUTSIDE_SCOPE
    assert fenced_off.refusal("read") == not_allowed.refusal("read")
    assert (fenced_off.detail, fenced_off.rule_id) == (not_allowed.detail, not_allowed.rule_id)


@pytest.mark.parametrize(
    "resource",
    [
        "GET https://admin.corp.example.:443/x",
        "GET https://admin.corp.example.:8443/x",
        "GET https://admin.corp.example:8443/x",
        "GET https://[0:0:0:0:0:ffff:a9fe:a9fe]/latest",
        "GET https://169.254.169.254/latest",
    ],
)
def test_a_fenced_host_is_refused_at_the_guard_however_it_is_written(resource):
    did, agent = identity()
    entry = {
        "action": "read",
        "resource": "GET https://*:*/**",
        "except": ["GET https://admin.corp.example/**", "GET https://169.254.169.254/**"],
    }
    guard = guard_for({"issuers": [did]}, [{"did": did, "allow": [entry]}])
    decision = guard.check(call(agent, resource), Call("read", resource))
    assert (decision.allowed, decision.reason) == (False, REASON_RESOURCE_OUTSIDE_SCOPE)
    beside = "GET https://www.corp.example/x"
    assert guard.check(call(agent, beside), Call("read", beside)).allowed


def test_the_rules_ask_for_a_chain_once_it_is_verified(world, monkeypatch):
    """A chain a credential only claims costs nothing: its blocks are read once
    the chain is verified."""
    asked = []
    real = RuleSet.check

    def watched(self, did, action, target, resource, chain=None, **options):
        asked.append(chain)
        return real(self, did, action, target, resource, chain, **options)

    monkeypatch.setattr(RuleSet, "check", watched)
    inside = "reports/private/q3"
    signed = json.loads(call(world["helper"], inside, parent_credential=world["grant"]))
    forged = {**signed, "proof": {**signed["proof"], "proofValue": "z" + "1" * 87}}
    decision = world["guard"].check(json.dumps(forged), Call("read", inside))
    assert not decision.allowed and decision.reason != REASON_RESOURCE_OUTSIDE_SCOPE
    assert asked == [()]
    decision = world["guard"].check(json.dumps(signed), Call("read", inside))
    assert (decision.allowed, decision.reason) == (False, REASON_RESOURCE_OUTSIDE_SCOPE)
    assert asked[1] == () and world["root_did"] in asked[2]


def test_a_resource_hidden_by_an_encoding_is_refused_at_the_guard(world):
    """Through the guard: an encoded letter never reaches the server."""
    credential = call(world["helper"], "reports/%70rivate/q3", parent_credential=world["grant"])
    decision = world["guard"].check(credential, Call("read", "reports/%70rivate/q3"))
    assert (decision.allowed, decision.reason) == (False, REASON_RESOURCE_OUTSIDE_SCOPE)


def test_a_call_that_signs_its_arguments_is_refused_where_an_except_holds():
    """A tool with no resource of its own signs its arguments as JSON. Where an
    except holds that is refused, even for arguments that name a file beside
    the fence; with no except the same call is allowed."""
    did, agent = identity()
    resource = call_resource({"path": "reports/q3.txt"})
    entry = {"action": "read", "resource": "**"}
    fenced_guard = guard_for(
        {"issuers": [did]}, [{"did": did, "allow": [{**entry, "except": ["reports/private"]}]}]
    )
    decision = fenced_guard.check(call(agent, resource), Call("read", resource))
    assert (decision.allowed, decision.reason) == (False, REASON_RESOURCE_OUTSIDE_SCOPE)
    assert decision.detail is None
    open_guard = guard_for({"issuers": [did]}, [{"did": did, "allow": [entry]}])
    assert open_guard.check(call(agent, resource), Call("read", resource)).allowed
    plain = "reports/q3.txt"
    assert fenced_guard.check(call(agent, plain), Call("read", plain)).allowed


# -- the rules on their own ---------------------------------------------------


def rules_of(*blocks) -> RuleSet:
    return load_policy_rules(list(blocks), default_target=TARGET)


def test_the_decision_names_the_fence_for_the_log_and_nothing_else():
    decision = rules_of(fenced("did:web:a.example")).check(
        "did:web:a.example", "read", TARGET, "reports/private/x"
    )
    assert (decision.allow, decision.reason, decision.rule_id) == (
        False,
        REASON_RESOURCE_OUTSIDE_SCOPE,
        None,
    )
    assert decision.fence == "root-fence"


def test_a_star_or_the_caller_in_the_chain_counts_once():
    rules = rules_of(fenced("did:web:a.example"), read_all("*", "everyone", "**"))
    for chain in (("*",), ("did:web:a.example",), ("did:web:a.example", "*", "did:web:a.example")):
        assert not rules.check(
            "did:web:a.example", "read", TARGET, "reports/private/x", chain=chain
        )
    # A "*" in a chain names no block of its own; a DID in it does.
    b = ("did:web:b.example", "read", TARGET, "reports/private/x")
    assert rules.check(*b, chain=("*",))
    assert not rules.check(*b, chain=("did:web:a.example",))
    assert rules.check(*b, chain=())


def test_without_a_chain_the_excepts_of_every_block_hold():
    """Code that does not know the caller's chain is not told that a fence in
    some other block is open: only an empty chain says there is none."""
    rules = rules_of(fenced("did:web:a.example"), read_all("did:web:b.example", "b", "**"))
    b = ("did:web:b.example", "read", TARGET)
    assert rules.check(*b, "reports/private/x", ()).allow
    decision = rules.check(*b, "reports/private/x")
    assert (decision.allow, decision.fence) == (False, "root-fence")
    assert rules.check(*b, "reports/public/x").allow
    assert rules.fence_hit(*b, "reports/private/x") == ("root-fence", False)
    assert rules.fence_hit(*b, "reports/private/x", ()) is None
    assert rules.fence_hit(*b, "reports", ()) is None
    assert rules.fence_hit(*b, "reports") is None
    assert rules.fence_hit(*b, "reports", under=True) == ("root-fence", False)


@pytest.mark.parametrize(
    "written, strict",
    [
        ("reports/q3.txt", True),
        ("/etc/hosts", True),
        ("reports/v1.2.3/notes_final-2.txt", True),
        ("api.example/items", True),
        ("https://api.example/items?page=2&q=%2A", True),
        ("GET https://api.example/items", True),
        ("POST https://api.example/charge#sha256:" + "0" * 64, True),
        ("https://api.example", True),
        ("https://api.example/", True),
        ("reports/my file (1).txt", False),
        ("slack/#general", False),
        ("C:/reports/q3.txt", False),
        ("ssh://git@github.com/org", False),
        ("http://api.example/x", False),
        ("https://api.example:8443/x", False),
        ("https://169.254.169.254/x", False),
        ("https://localhost/x", False),
        ("https://API.example/x", False),
        ("https://api.example/x/", False),
        ("https://api.example/x?a=b+c", False),
        ("https://api.example/x#sha256:" + "0" * 64, False),
        ("", False),
        ("/", False),
        ("reports//x", False),
        ("reports/", False),
        ("-f/etc/passwd", False),
        ("reports/private./x", False),
        ("reports/%70rivate", False),
        ("reports/*", False),
        ("local://reports/private/x", False),
        ("u@localhost:/etc/shadow", False),
        ("reports/caf\u00e9", False),
    ],
)
def test_strict_problem(written, strict):
    assert strict_problem(written) == (None if strict else STRICT_FORM)


def test_a_web_guard_call_may_name_any_host_on_http():
    assert strict_problem("GET http://localhost:8000/admin", any_host=True) is None
    assert strict_problem("GET http://[::1]:8000/a?b=1", any_host=True) is None
    assert strict_problem("GET http://localhost:8000/admin") == STRICT_FORM
    assert strict_problem("GET http://u@h/admin", any_host=True) == STRICT_FORM
    assert strict_problem("GET ftp://h.example/admin", any_host=True) == STRICT_FORM


@pytest.mark.parametrize(
    "written, loads",
    [
        ("reports/*/pay*", True),
        ("* https://*.example:*/x/**", True),
        ("file:///etc/**", True),
        ("ssh://db.example:22/**", True),
        ("http://169.254.169.254/**", True),
        ("reports/*.", False),
        ("ssh://git@h.example/org", False),
        ("ssh://127.1/**", False),
        ("127.0.0.1:8080/admin", False),
        ("C:/secret", False),
        ("slack/#private", False),
        ("reports/my file", False),
    ],
)
def test_an_except_loads_only_in_a_strict_form(written, loads):
    from vouch.policy.rules import RuleError, normalize_except

    if loads:
        normalize_except(written, None)
    else:
        with pytest.raises(RuleError, match="must be a path whose parts hold only"):
            normalize_except(written, None)


def test_64_long_excepts_against_a_long_name_answer_at_once():
    """The same linear matcher, with the limits on except lists."""
    many = ["/".join(["a", "**"] * 31 + ["b%d" % i]) for i in range(64)]
    rules = rules_of({"did": "*", "allow": [{"action": "read", "resource": "**", "except": many}]})
    name = "/".join(["a"] * 4000)
    started = time.monotonic()
    assert rules.check("did:web:a.example", "read", TARGET, name)
    assert not rules.check("did:web:a.example", "read", TARGET, name + "/b7")
    assert time.monotonic() - started < 5


def test_adding_an_except_never_allows_a_call():
    """Each shared case with an except, against the same rules without it."""
    vectors = json.loads((ROOT / "test-vectors/policy-rules/cases.json").read_text("utf-8"))
    checked = 0
    for case in vectors["cases"]:
        blocks = case.get("rules", {}).get("rules")
        if '"except"' not in json.dumps(blocks) or not load_rules(case["rules"]).ok:
            continue
        without = json.loads(json.dumps(case["rules"]))
        for block in without["rules"]:
            for entry in block["allow"]:
                entry.pop("except", None)
        asked = [case.get("did", vectors["did"]), case["action"], case["target"], case["resource"]]
        for chain in (None, (), case.get("chain", ())):
            fenced_off = load_rules(case["rules"]).check(*asked, chain)
            open_rules = load_rules(without).check(*asked, chain)
            assert open_rules.allow or not fenced_off.allow, case["name"]
        checked += 1
    assert checked > 100


def test_a_rules_file_with_a_bad_except_denies_everything():
    document = {
        "version": 2,
        "rules": [{"did": "did:web:a.example", "allow": [{**FENCED, "except": ["logs/**"]}]}],
    }
    rules = load_rules(document)
    assert not rules.ok
    assert "except" in rules.malformed_reason


# -- the signer ---------------------------------------------------------------


def signer_policy(*blocks, **trust):
    return Policy.from_dict({"version": 1, "trust": trust, "rules": list(blocks)}, env={})


def test_the_signer_refuses_to_sign_into_its_own_fence():
    """Signing asks the same rules."""
    policy = signer_policy(fenced("did:web:me.example"))
    refused = signing_refusal(policy, "did:web:me.example", "read", TARGET, "reports/private/x")
    assert refused is not None and refused.reason == REASON_RESOURCE_OUTSIDE_SCOPE
    assert signing_refusal(policy, "did:web:me.example", "read", TARGET, "reports/public/x") is None


def test_the_signer_refuses_a_grant_that_reaches_into_a_fence():
    """At the signer: a grant for reports covers reports/private too."""
    policy = signer_policy(fenced("did:web:me.example"))
    me = "did:web:me.example"
    refused = signing_refusal(policy, me, "read", TARGET, "reports", subtree=True)
    assert refused is not None and refused.reason == REASON_RESOURCE_OUTSIDE_SCOPE
    assert signing_refusal(policy, me, "read", TARGET, "reports/public", subtree=True) is None
    # A fence with a * in it reaches into every folder it can name.
    starred = signer_policy({"did": me, "allow": [{**FENCED, "except": ["reports/*/private/**"]}]})
    assert signing_refusal(starred, me, "read", TARGET, "reports/eu", subtree=True) is not None
    assert signing_refusal(starred, me, "read", TARGET, "reports/eu/public", subtree=True) is None
    assert rules_problem(policy.rules, me, "read", TARGET, "reports", subtree=True) is not None


def test_a_fence_for_everyone_holds_for_a_signer_the_star_rules_do_not_cover():
    me = "did:web:me.example"
    everyone = {
        "did": "*",
        "allow": [{"action": "read", "target": TARGET, "resource": "**", "except": ["vault/**"]}],
    }
    policy = signer_policy(everyone, read_all(me, "mine", "**"), issuers=["did:web:other.example"])
    assert signing_refusal(policy, me, "read", TARGET, "vault/keys") is not None
    assert signing_refusal(policy, me, "read", TARGET, "public", subtree=True) is None
    assert signing_refusal(policy, me, "read", TARGET, "public/vault", subtree=True) is None
    assert signing_refusal(policy, me, "read", TARGET, "vault", subtree=True) is not None


def test_the_signer_holds_the_fences_of_the_grant_it_signs_under():
    root_did, root = identity()
    me_did, _me = identity()
    policy = signer_policy(fenced(root_did), read_all(me_did, "mine"))
    parent = grant(root, me_did)
    asked = (me_did, "read", TARGET, "reports/private/x")
    assert signing_refusal(policy, *asked) is None
    refused = signing_refusal(policy, *asked, parent=parent)
    assert refused is not None and refused.reason == REASON_RESOURCE_OUTSIDE_SCOPE
    assert signing_refusal(policy, me_did, "read", TARGET, "reports/x", parent=parent) is None


def test_a_signer_of_any_action_still_holds_every_except():
    """signing.allowAnyAction skips the rules, and an except is no rule it
    skips: no other setting opens it."""
    root_did, root = identity()
    me_did, _me = identity()
    policy = Policy.from_dict(
        {
            "version": 1,
            "signing": {"allowAnyAction": True},
            "rules": [fenced(me_did), {"did": root_did, "allow": [
                {**FENCED, "resource": "**", "except": ["vault/**"]}]}],
        },
        env={},
    )  # fmt: skip

    def refused(resource, **more):
        return signing_refusal(policy, me_did, "read", TARGET, resource, **more)

    assert refused("reports/private/x").reason == REASON_RESOURCE_OUTSIDE_SCOPE
    assert refused("reports/%70rivate/x") is not None
    assert refused("reports", subtree=True) is not None
    assert refused("reports/public", subtree=True) is None
    assert refused("reports/public/x") is None and refused("anything/else") is None
    assert signing_refusal(policy, me_did, "write", TARGET, "reports/private/x") is None
    # Those of the grant it signs under hold too, and only then.
    parent = grant(root, me_did)
    assert refused("vault/keys") is None
    assert refused("vault/keys", parent=parent) is not None
    assert refused("elsewhere", parent=parent) is None
    assert refused("elsewhere", parent=[]).grant


def test_check_action_holds_the_excepts_its_signing_tools_do(monkeypatch):
    pytest.importorskip("mcp", reason="MCP SDK not installed")
    from vouch.servers import mcp_signer

    me_did, me = identity()
    other = "did:web:helper.example"
    document = {"version": 1, "rules": [fenced(me_did), read_all(other, "helper", "**")]}
    monkeypatch.setattr(mcp_signer, "resolve_signer", lambda: me)
    monkeypatch.setattr(mcp_signer, "_operator_grant", lambda own: NoGrant)
    for signing in ({}, {"allowAnyAction": True}):
        policy = Policy.from_dict({**document, "signing": signing}, env={})
        monkeypatch.setattr(mcp_signer, "_policy", lambda policy=policy: policy)

        def ask(did, resource):
            return mcp_signer.check_action("read", TARGET, resource, did)

        assert ask(me_did, "reports/public/x").startswith("ALLOW")
        denied = ask(me_did, "reports/private/x")
        # No command can open a fence: only the fixed help line follows.
        assert (
            denied
            == f"DENY: resource outside scope\nWhat to do: {help_for(REASON_RESOURCE_OUTSIDE_SCOPE)}"
        )
        # Another DID gets the guard's answer for a caller with no grant, and
        # is told that a grant brings the excepts of its DIDs.
        assert ask(other, "reports/public/x").startswith("ALLOW")
        allowed = ask(other, "reports/private/x")
        assert allowed.startswith("ALLOW") and "excepts of the DIDs in that grant" in allowed


@pytest.mark.parametrize(
    "did",
    ["did:web:me.example ", "did:web:me.example\t", "did:WEB:me.example", "did:web:me..example"],
)
def test_a_block_did_no_caller_can_present_does_not_load_through_either_loader(did):
    from vouch.policy.rules import RuleError, load_policy_rules, load_rules

    blocks = [{"did": did, "allow": [{**FENCED, "resource": "**", "except": ["reports/private"]}]}]
    with pytest.raises(RuleError, match="no caller's DID matches it"):
        load_policy_rules(blocks)
    assert load_rules({"version": 2, "rules": blocks}).malformed_reason is not None


@pytest.mark.parametrize("did", [" did:web:me.example", "alice", "did:web:me.example ", ""])
def test_a_block_with_an_except_and_no_did_does_not_load_on_its_own(did):
    """The stand-alone rules loader takes a block name that is not a DID, but
    not for a block with an except, as that except would hold for nobody."""
    entry = {**FENCED, "resource": "**", "except": ["reports/private"]}
    assert load_rules({"version": 2, "rules": [{"did": did, "allow": [entry]}]}).malformed_reason
    plain = {**FENCED, "resource": "**"}
    if did:
        assert load_rules({"version": 2, "rules": [{"did": did, "allow": [plain]}]}).ok


def test_the_every_caller_block_loads_with_an_except():
    entry = {**FENCED, "resource": "**", "except": ["reports/private"]}
    assert load_rules({"version": 2, "rules": [{"did": "*", "allow": [entry]}]}).ok


def test_a_did_the_words_say_to_write_always_loads():
    """A refusal names a DID to write only when that one loads, and every other
    refusal of a did:web says what keeps it from loading."""
    import random

    from vouch.policy.rules import block_did_problem

    scid = "QmPEQVM1JPTyrvEgBcDXwjK4TeyLGSX1PxjgyeAisdWM1p"
    seeds = [
        "did:web:me.example",
        "did:web:me.example%3A8443:team",
        f"did:webvh:{scid}:me.example",
        "did:webvh:abc:me.example",
    ]
    signs = [
        "A",
        "E",
        ".",
        "..",
        "_",
        "-",
        "%2E",
        "%3A",
        "%3A0443",
        ":",
        "::",
        "#x",
        "?y",
        "0",
        "localhost",
    ]
    rng = random.Random(20261225)
    hinted = 0
    for _ in range(4000):
        did = rng.choice(seeds)
        for _ in range(rng.randint(1, 3)):
            at = rng.randrange(8, len(did) + 1)
            did = did[:at] + rng.choice(signs) + did[at:]
        problem = block_did_problem(did)
        if problem is None:
            continue
        head, _, shown = problem.partition("; write ")
        if shown:
            hinted += 1
            assert block_did_problem(shown) is None, (did, problem)
        elif head.startswith("is not a did:"):
            assert ", as " in head, (did, problem)
    assert hinted > 100


def test_check_action_speaks_of_excepts_only_for_a_policy_that_has_one(monkeypatch):
    pytest.importorskip("mcp", reason="MCP SDK not installed")
    from vouch.servers import mcp_signer

    me_did, me = identity()
    other = "did:web:helper.example"
    document = {
        "version": 1,
        "rules": [read_all(me_did, "mine", "**"), read_all(other, "helper", "**")],
    }
    policy = Policy.from_dict(document, env={})
    monkeypatch.setattr(mcp_signer, "resolve_signer", lambda: me)
    monkeypatch.setattr(mcp_signer, "_operator_grant", lambda own: NoGrant)
    monkeypatch.setattr(mcp_signer, "_policy", lambda: policy)
    answer = mcp_signer.check_action("read", TARGET, "reports/q3.txt", other)
    assert answer == "ALLOW: read on reports/q3.txt (rule helper)."
    assert mcp_signer.check_action("read", TARGET, "reports/q3.txt", me_did).startswith("ALLOW")


class NoGrant:
    parent = None


def test_who_receives_a_grant_is_held_to_its_own_excepts(monkeypatch):
    """The delegate tool asks the delegatee's block and the "*" block. An
    except in some other agent's block says nothing about this grant."""
    pytest.importorskip("mcp", reason="MCP SDK not installed")
    from vouch.servers import mcp_signer

    helper, other = "did:web:helper.example", "did:web:other.example"
    everyone = {"did": "*", "allow": [{**FENCED, "resource": "**", "except": ["vault/**"]}]}
    rules = [read_all(helper, "helper", "**"), fenced(other), everyone]
    policy = Policy.from_dict({"version": 1, "rules": rules}, env={})
    monkeypatch.setattr(mcp_signer, "_policy", lambda: policy)

    def refused(resource, to=helper):
        return mcp_signer._delegatee_refusal(to, "read", TARGET, resource)

    assert refused("reports") is None
    assert "resource outside scope" in refused("vault")
    assert "resource outside scope" in refused("vault/keys")
    assert "resource outside scope" in refused("reports", to=other)
    assert refused("reports/public", to=other) is None


def test_a_grant_the_signer_cannot_read_is_refused_when_the_policy_has_an_except():
    me_did, _me = identity()
    policy = signer_policy(fenced(me_did))
    refused = signing_refusal(policy, me_did, "read", TARGET, "reports/x", parent=[])
    assert refused is not None and refused.grant


# -- a policy written back out ------------------------------------------------


def test_to_dict_keeps_every_except_and_reads_back_the_same():
    """Vouch policy check --show and the signer's policy amend."""
    policy = signer_policy(fenced("did:web:me.example"))
    written = policy.to_dict()
    entry = written["rules"][0]["allow"][0]
    assert entry["except"] == ["reports/private/**"]
    again = Policy.from_dict(written, env={})
    for resource in ("reports/private/x", "reports/public/x"):
        asked = ("did:web:me.example", "read", TARGET, resource)
        assert again.rules.check(*asked) == policy.rules.check(*asked)
    assert (
        "except"
        not in signer_policy(read_all("did:web:me.example")).to_dict()["rules"][0]["allow"][0]
    )


def test_a_web_address_except_written_back_out_loads_again():
    """A policy written back out holds each except in its one form, which
    must load again."""
    entry = {
        "action": "http",
        "target": "api",
        "resource": "GET https://API.example:443/**",
        "except": ["get https://API.example/Private/**"],
    }
    policy = signer_policy({"did": "did:web:me.example", "allow": [entry]})
    written = policy.to_dict()
    assert written["rules"][0]["allow"][0]["except"] == ["GET https://api.example/Private/**"]
    again = Policy.from_dict(written, env={})
    asked = ("did:web:me.example", "http", "api", "GET https://api.example/private/x")
    assert not again.rules.check(*asked) and not policy.rules.check(*asked)


# -- the command line ---------------------------------------------------------


@pytest.fixture
def here(tmp_path, monkeypatch):
    home, folder = tmp_path / "home", tmp_path / "server"
    home.mkdir()
    folder.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("VOUCH_DIR", str(home / ".vouch"))
    for name in ("VOUCH_POLICY", "VOUCH_KEY", "VOUCH_DID", "VOUCH_KEY_PASSPHRASE", "VOUCH_GRANT"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.chdir(folder)
    return folder


@pytest.fixture
def no_identity(tmp_path, monkeypatch):
    from vouch.keys import KeyManager

    directory, real = str(tmp_path / "keys"), KeyManager.__init__
    monkeypatch.setattr(
        KeyManager, "__init__", lambda self, key_dir=directory: real(self, directory)
    )


def run(capsys, *argv):
    capsys.readouterr()
    code = cli.main(list(argv))
    out = capsys.readouterr()
    return code, out.out, out.err


def read(path="vouch-policy.json"):
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


def test_policy_check_show_prints_the_except_list(here, capsys):
    with open("vouch-policy.json", "w", encoding="utf-8") as handle:
        json.dump(
            {
                "version": 1,
                "target": TARGET,
                "trust": {"issuers": ["did:web:a.example"]},
                "rules": [fenced("*")],
            },
            handle,
        )
    code, out, err = run(capsys, "policy", "check", "--show")
    assert code == 0, err
    shown = json.loads(out.split("\n", 1)[1])
    assert shown["rules"][0]["allow"][0]["except"] == ["reports/private/**"]


def test_policy_init_writes_except_like_resource(here, capsys):
    root, _ = identity()
    argv = ["policy", "init", "--root", root, "--resource", "reports"]
    code, out, err = run(capsys, *argv, "--except", "reports/private", "--except", "reports/hr/*")
    assert code == 0, err
    entry = read()["rules"][0]["allow"][0]
    assert entry["resource"] == "reports/**"
    assert entry["except"] == ["reports/private", "reports/hr/*"]
    assert "as a plain path or an https address with a host name, such as reports/q3.txt." in out
    lines = out.splitlines()
    note = next(at for at, line in enumerate(lines) if "Where an except holds" in line)
    assert note > next(at for at, line in enumerate(lines) if "Who may call" in line)
    assert lines[note].endswith("refused there.")
    grant_at = next(at for at, line in enumerate(lines) if "vouch delegate --to" in line)
    assert "--resource reports --out" in lines[grant_at]
    assert lines[grant_at + 1].strip() == (
        "The grant may cover what --except leaves out: the guard still refuses each call into it."
    )
    rules = load_policy("vouch-policy.json").rules
    assert not rules.check(root, "read", "anything", "reports/private/q3")
    assert not rules.check(root, "read", "anything", "reports/hr/eu/q3")
    assert rules.check(root, "read", "anything", "reports/public/q3")


@pytest.mark.parametrize(
    "resource,excepts,example",
    [
        ("reports", ["reports/private"], "reports/q3.txt"),
        ("reports", ["reports/q3.txt"], "reports/notes.txt"),
        ("reports/q3.txt", ["reports/q3.txt/a"], "reports/q3.txt"),
        ("https://api.example/**", ["https://api.example/admin"], "https://api.example/x"),
        ("https://api.example/**", ["https://api.example/x"], "https://api.example"),
        ("data/*.csv", ["data/a.csv"], None),
        ("**", ["reports"], "notes.txt"),
        ("**", ["reports", "notes.txt"], None),
    ],
)
def test_the_except_note_shows_a_call_the_rule_allows_and_no_except_covers(
    resource, excepts, example
):
    from vouch.cli import _plain_example

    assert _plain_example(resource, excepts) == example


def test_the_except_note_drops_its_example_when_none_fits(here, capsys):
    root, _ = identity()
    argv = ["policy", "init", "--root", root, "--resource", "data/*.csv"]
    code, out, err = run(capsys, *argv, "--except", "data/a.csv")
    assert code == 0, err
    assert "an https address with a host name. A tool" in out
    assert "such as" not in out


def test_the_except_note_never_shows_a_call_an_except_covers(here, capsys):
    root, _ = identity()
    argv = ["policy", "init", "--root", root, "--resource", "reports"]
    code, out, err = run(capsys, *argv, "--except", "reports/q3.txt")
    assert code == 0, err
    assert "such as reports/notes.txt." in out
    assert "such as reports/q3.txt" not in out


def test_policy_init_shows_a_call_that_fits_a_web_resource(here, capsys):
    root, _ = identity()
    argv = ["policy", "init", "--root", root, "--resource", "https://api.example/**"]
    code, out, err = run(capsys, *argv, "--except", "https://api.example/admin")
    assert code == 0, err
    assert "such as https://api.example/x." in out
    assert "reports/q3.txt" not in out


def test_policy_init_keeps_an_except_inside_a_one_level_resource(here, capsys):
    root, _ = identity()
    argv = ["policy", "init", "--root", root, "--resource", "reports/*"]
    code, _out, err = run(capsys, *argv, "--except", "reports/private")
    assert code == 0, err
    assert read()["rules"][0]["allow"][0]["except"] == ["reports/private"]


@pytest.mark.parametrize("extra", [[], ["--resource", "reports"]])
def test_policy_init_says_an_except_with_no_action_holds_for_every_tool(here, capsys, extra):
    root, _ = identity()
    code, out, err = run(
        capsys, "policy", "init", "--root", root, *extra, "--except", "reports/private"
    )
    assert code == 0, err
    assert "With no --action, that holds for every tool here." in out
    rules = load_policy("vouch-policy.json").rules
    # It does: another tool's call with a name that is not plain is refused.
    assert not rules.check(root, "search", "anything", "cats & dogs")
    assert not rules.check(root, "send_email", "anything", "reports/private/q3")


def test_policy_init_keeps_quiet_on_every_tool_when_an_action_is_named(here, capsys):
    root, _ = identity()
    argv = ["policy", "init", "--root", root, "--action", "read_file", "--resource", "reports"]
    code, out, err = run(capsys, *argv, "--except", "reports/salaries.csv")
    assert code == 0, err
    assert "With no --action" not in out
    assert "as a plain path or an https address with a host name, such as reports/q3.txt." in out
    rules = load_policy("vouch-policy.json").rules
    assert not rules.check(root, "read_file", "anything", "reports/salaries.csv")
    assert not rules.check(root, "read_file", "anything", "reports/SALARIES.csv")
    assert rules.check(root, "read_file", "anything", "reports/q3.txt")


def test_policy_init_without_an_except_says_nothing_about_tools(here, capsys):
    root, _ = identity()
    code, out, err = run(capsys, "policy", "init", "--root", root)
    assert code == 0, err
    assert "With no --action" not in out and "Where an except holds" not in out


@pytest.mark.parametrize(
    "resource,given", [("reports", "reports"), ("reports/*", "reports/**"), ("reports", "*")]
)
def test_policy_init_refuses_an_except_that_is_all_of_its_resource(here, capsys, resource, given):
    root, _ = identity()
    argv = ["policy", "init", "--root", root, "--resource", resource, "--except", given]
    code, _out, err = run(capsys, *argv)
    assert code == 1 and "is all of what --resource allows" in err, err
    assert not os.path.exists("vouch-policy.json")


def test_policy_init_refuses_an_except_outside_every_resource(here, capsys):
    root, _ = identity()
    code, _out, err = run(
        capsys, "policy", "init", "--root", root, "--resource", "reports", "--except", "logs"
    )
    assert code == 1 and "--except logs" in err
    assert not os.path.exists("vouch-policy.json")


@pytest.mark.parametrize(
    "given,words",
    [("C:secret", "letters, digits"), ("reports/~u", "letters, digits"), ("reports/a b", "a host")],
)
def test_policy_init_says_why_an_except_does_not_load(here, capsys, given, words):
    """The command line asks the policy loader's own check, so it gives the
    loader's words at once."""
    root, _ = identity()
    argv = ["policy", "init", "--root", root, "--resource", "**", "--except", given]
    code, _out, err = run(capsys, *argv)
    assert code == 1 and f"--except {given} must be a path whose parts" in err and words in err, err
    assert not os.path.exists("vouch-policy.json")


def test_a_signer_rule_added_beside_a_fence_says_the_fence_still_holds(here, capsys, no_identity):
    """A rule added later by the command line does not quietly open a
    fence, and the command says so."""
    me, _ = identity()
    with open("vouch-policy.json", "w", encoding="utf-8") as handle:
        json.dump({"version": 1, "rules": [fenced(me, "keep-out")]}, handle)
    argv = ["policy", "init", "--signer", "--did", me, "--action", "read", "--target", TARGET]
    code, out, err = run(capsys, *argv, "--resource", "reports")
    assert code == 0, err
    assert "keep-out" in out and "reports/private/**" in out
    rules = load_policy("vouch-policy.json").rules
    assert not rules.check(me, "read", TARGET, "reports/private/x")


# -- the starter gates of vouch onboard ---------------------------------------


#: A rule that says more than an action on any target and resource, or that a
#: reader may take for one that does not.
LIMITS = [
    {"except": ["reports/private/**"]},
    {"except": None},
    {"resource": "reports/**"},
    {"resource": None},
    {"resource": ["**"]},
    {"target": "files"},
    {"target": None},
    {"tier": "critical"},
    {"excpet": ["reports/private/**"]},
    {"Except": ["reports/private/**"]},
    {"action": None},
    {"action": 7},
    {"action": ""},
    {"action": "*"},
]


def gate_policy(limit, without=None):
    from vouch.tools import onboard

    document = onboard.policy_document("did:web:agent.example.com", "read-only")
    entry = document["rules"][0]["allow"][0]
    entry.update(limit)
    entry.pop(without, None)
    return document


def gate_policy_with_root(root_entry):
    """A policy the gate reads in full for its issuer, plus a block for a root
    the issuer may act under."""
    document = gate_policy({})
    document["rules"].append({"did": "did:key:z6MkRootExample", "allow": [root_entry]})
    return document


#: A root's entry that holds for the issuer through a grant, which the gate
#: does not read, and one that does not.
ROOT_FENCE = {"action": "read", "target": "*", "resource": "**", "except": ["reports/private"]}
ROOT_OPEN = {"action": "*", "target": "files", "resource": "reports/**"}


def gate(lang, policy):
    """The starter gate for ``lang``, for the policy file ``policy``."""
    from vouch.tools import onboard

    values = {
        "DID_LITERAL": json.dumps("did:web:agent.example.com"),
        "PUBLIC_KEY_JWK_LITERAL": json.dumps("{}"),
        "PUBLIC_KEY_JWK_OBJECT": "{}",
        "PQ_KEY_LINES": "",
        "POLICY_LITERAL": json.dumps(str(policy)),
        "GATE_CALL": "(False, None)",
    }
    source = onboard._VERIFIER_SNIPPETS[lang]
    for name, value in values.items():
        source = source.replace(f"@@{name}@@", value)
    return source


@pytest.mark.parametrize("limit", [*LIMITS, {}], ids=str)
def test_the_python_starter_gate_starts_only_on_rules_it_reads_in_full(tmp_path, limit):
    """The generated gate compares the action alone, so it must not start
    on a policy whose other limits it would ignore."""
    pytest.importorskip("fastapi")
    policy = tmp_path / "vouch-policy.json"
    policy.write_text(json.dumps(gate_policy(limit)))
    code = compile(gate("python", policy), "vouch-verifier.py", "exec")
    if not limit:
        scope = {"__name__": "gate"}
        exec(code, scope)
        assert scope["ALLOWED_ACTIONS"]
        policy.write_text(json.dumps(gate_policy_with_root(ROOT_OPEN)))
        exec(code, {"__name__": "gate"})
        policy.write_text(json.dumps(gate_policy_with_root(ROOT_FENCE)))
        with pytest.raises(SystemExit, match="checks the action alone"):
            exec(code, {"__name__": "gate"})
        policy.write_text(json.dumps(gate_policy({})))
        for missing in ("target", "resource", "action"):
            policy.write_text(json.dumps(gate_policy({}, without=missing)))
            with pytest.raises(SystemExit, match="checks the action alone"):
                exec(code, {"__name__": "gate"})
        return
    with pytest.raises(SystemExit, match="checks the action alone"):
        exec(code, {"__name__": "gate"})


def test_the_typescript_starter_gate_starts_only_on_rules_it_reads_in_full(tmp_path):
    esbuild = ROOT / "packages/sdk-ts/node_modules/.bin/esbuild"
    if not esbuild.exists():
        pytest.skip("the TypeScript packages are not installed")
    policy = tmp_path / "vouch-policy.json"
    source = gate("typescript", policy)
    start, end = source.index("const ISSUER_DID"), source.index("export async function")
    text = 'import { readFileSync } from "node:fs";\n' + source[start:end]
    script = tmp_path / "gate.mjs"
    built = subprocess.run(
        [str(esbuild), "--loader=ts", "--format=esm"], input=text, capture_output=True, text=True
    )
    assert built.returncode == 0, built.stderr
    script.write_text(built.stdout + "console.log([...ALLOWED].length);\n")

    def starts(document):
        policy.write_text(json.dumps(document))
        return subprocess.run(["node", str(script)], capture_output=True, text=True)

    good = starts(gate_policy({}))
    assert good.returncode == 0 and int(good.stdout) > 0, good.stderr
    for limit in LIMITS:
        done = starts(gate_policy(limit))
        assert done.returncode != 0 and "checks the action alone" in done.stderr, limit
    assert starts(gate_policy({}, without="resource")).returncode != 0
    assert starts(gate_policy_with_root(ROOT_OPEN)).returncode == 0
    fenced = starts(gate_policy_with_root(ROOT_FENCE))
    assert fenced.returncode != 0 and "checks the action alone" in fenced.stderr


def test_the_go_starter_gate_starts_only_on_rules_it_reads_in_full(tmp_path):
    go = shutil.which("go")
    if go is None:
        pytest.skip("go is not installed")
    policy = tmp_path / "vouch-policy.json"
    source = gate("go", policy)
    program = tmp_path / "gate"
    program.mkdir()
    (program / "go.mod").write_text("module gate\n\ngo 1.21\n")
    (program / "main.go").write_text(
        'package main\n\nimport (\n\t"encoding/json"\n\t"errors"\n\t"fmt"\n\t"os"\n)\n\n'
        'const IssuerDID = "did:web:agent.example.com"\n\n'
        + source[source.index("func loadAllowed(") :]
        + "\nfunc main() {\n\tallowed, err := loadAllowed(os.Args[1])\n"
        "\tif err != nil {\n\t\tfmt.Fprintln(os.Stderr, err)\n\t\tos.Exit(1)\n\t}\n"
        "\tfmt.Println(len(allowed))\n}\n"
    )
    binary = program / "gate"
    env = {**os.environ, "GOFLAGS": "", "GOPROXY": "off"}
    built = subprocess.run(
        [go, "build", "-o", str(binary), "."], cwd=program, env=env, capture_output=True, text=True
    )
    assert built.returncode == 0, built.stderr

    def starts(document):
        policy.write_text(json.dumps(document))
        return subprocess.run([str(binary), str(policy)], capture_output=True, text=True)

    good = starts(gate_policy({}))
    assert good.returncode == 0 and int(good.stdout) > 0, good.stderr
    for limit in LIMITS:
        done = starts(gate_policy(limit))
        assert done.returncode != 0 and "checks the action alone" in done.stderr, limit
    assert starts(gate_policy({}, without="resource")).returncode != 0
    assert starts(gate_policy_with_root(ROOT_OPEN)).returncode == 0
    fenced = starts(gate_policy_with_root(ROOT_FENCE))
    assert fenced.returncode != 0 and "checks the action alone" in fenced.stderr


# -- what the server's log and the owner's tools say --------------------------


def test_the_log_says_when_a_resource_is_not_in_a_strict_form(world, caplog):
    """The log tells a call the except covers from one it refuses only because
    the resource is not in a strict form, and says which forms are."""
    guard = world["guard"]
    with caplog.at_level(logging.WARNING, logger="vouch.guard"):
        credential = call(world["root"], "reports/$x/q3")
        assert not guard.check(credential, Call("read", "reports/$x/q3")).allowed
    assert "not in a strict form, which the except in rule root-fence needs" in caplog.text
    # The log says which forms are allowed; the caller is told only resource
    # outside scope.
    assert f"needs: {STRICT_FORM}" in caplog.text
    caplog.clear()
    with caplog.at_level(logging.WARNING, logger="vouch.guard"):
        credential = call(world["root"], "reports/private/q3")
        assert not guard.check(credential, Call("read", "reports/private/q3")).allowed
    assert "an except in rule root-fence" in caplog.text and "strict form" not in caplog.text


def test_the_rules_say_which_kind_of_fence_refused():
    rules = Policy.from_dict({"version": 1, "rules": [fenced("did:web:me.example")]}).rules
    asked = ("did:web:me.example", "read", TARGET)
    covered = rules.check(*asked, "reports/private/x", ())
    assert (covered.fence, covered.not_plain) == ("root-fence", False)
    unplain = rules.check(*asked, "reports/$x/q3", ())
    assert (unplain.fence, unplain.not_plain) == ("root-fence", True)
    assert unplain.plain_problem == STRICT_FORM
    assert covered.plain_problem is None


def test_the_caller_is_never_told_why_a_resource_is_not_in_a_strict_form(world):
    """The words are for the server's log and the owner. The caller gets the
    same refusal as for any resource outside what is allowed."""
    credential = call(world["root"], "reports/$x/q3")
    decision = world["guard"].check(credential, Call("read", "reports/$x/q3"))
    assert not decision.allowed
    assert "strict" not in (decision.detail or "")
    assert "strict" not in str(decision.reason)


@pytest.mark.parametrize("any_action", [False, True])
def test_a_signer_refused_by_an_except_offers_no_command(any_action):
    """No rule added opens a fence, so the owner is told what is true."""
    from vouch.servers._signing_rules import signing_problem

    me = "did:web:me.example"
    entry = {"id": "keep-out", "action": "read", "target": TARGET, "resource": "**"}
    document = {
        "version": 1,
        "signing": {"allowAnyAction": any_action},
        "rules": [{"did": me, "allow": [{**entry, "except": ["reports/private"]}]}],
    }
    policy = Policy.from_dict(document, source="mine.json", env={})

    def problem(resource):
        return signing_problem(
            policy, me, {"action": "read", "target": TARGET, "resource": resource}, None
        )

    covered = problem("reports/private/q3")
    assert "vouch policy init" not in covered
    assert "An except in rule keep-out leaves this resource out" in covered
    unplain = problem('{"path": "notes.txt"}')
    assert "vouch policy init" not in unplain
    assert "needs a resource of its own" in unplain
    # The owner is told which forms are allowed.
    assert f"not: {STRICT_FORM}." in problem("reports/a&b")
    assert f"not: {STRICT_FORM}." in problem("//fs.example@SSL/hr")
    assert problem("reports/q3") is None


def test_the_mcp_signer_refusal_offers_no_command_for_an_except(monkeypatch):
    pytest.importorskip("mcp", reason="MCP SDK not installed")
    from vouch.servers import mcp_signer

    me = "did:web:me.example"
    policy = Policy.from_dict({"version": 1, "rules": [fenced(me)]}, env={})
    monkeypatch.setattr(mcp_signer, "_policy", lambda: policy)
    refusal = json.loads(mcp_signer._signing_refusal(me, "read", TARGET, "reports/private/x"))
    assert refusal["reason"] == REASON_RESOURCE_OUTSIDE_SCOPE and "fix" not in refusal


# -- rules made by hand, and the blocks named in a refusal ---------------------


def test_a_rule_set_made_by_hand_holds_its_excepts():
    from vouch.policy.rules import Rule, RuleError

    me = "did:web:me.example"
    later = RuleSet()
    later.by_did[me] = [Rule("read", TARGET, "reports/**", excepts=("reports/private",))]
    assert not later.check(me, "read", TARGET, "reports/private/x")
    assert later.check(me, "read", TARGET, "reports/public/x")
    for written in ("/reports/private", "reports/private/"):
        made = RuleSet(by_did={me: [Rule("read", TARGET, "reports/**", excepts=(written,))]})
        assert not made.check(me, "read", TARGET, "reports/private/x")
    for bad in ("reports/%70rivate", "reports/$x", "logs"):
        with pytest.raises(RuleError):
            Rule("read", TARGET, "reports/**", excepts=(bad,))


def test_with_no_chain_the_callers_block_is_named_first():
    """The same entry is named in every language: the caller's block, the "*"
    block, then the rest by DID."""
    z, a, b = "did:web:z.example", "did:web:a.example", "did:web:b.example"
    rules = load_policy_rules(
        [
            {"did": z, "allow": [{"id": "z-fence", **FENCED, "resource": "**", "except": ["r/p"]}]},
            {"did": a, "allow": [{"id": "a-fence", **FENCED, "resource": "**", "except": ["r/p"]}]},
            {"did": b, "allow": [{"id": "b-open", **FENCED, "resource": "**"}]},
        ]
    )
    assert rules.check(a, "read", TARGET, "r/p").fence == "a-fence"
    assert rules.fence_hit(b, "read", TARGET, "r/p/x") == ("a-fence", False)
    assert rules.fence_hit(b, "read", TARGET, "r/p/x", ()) is None


def test_an_except_in_a_block_whose_did_has_an_upper_case_domain_does_not_load():
    from vouch.policy import PolicyError

    block = {"did": "did:web:Corp.example", "allow": [{**FENCED, "except": ["reports/p"]}]}
    with pytest.raises(PolicyError, match="write did:web:corp.example"):
        Policy.from_dict({"version": 1, "rules": [block]}, env={})
    # Without an except, such a block only refuses, as before.
    del block["allow"][0]["except"]
    Policy.from_dict({"version": 1, "rules": [block]}, env={})


def test_a_grant_for_the_file_root_reaches_into_a_name_except():
    me = "did:web:me.example"
    policy = signer_policy(
        {"did": me, "allow": [{**FENCED, "resource": "**", "except": ["reports/private"]}]}
    )
    for root in ("file://localhost", "file://localhost/", "file://srv.example", "file:///"):
        assert signing_refusal(policy, me, "read", TARGET, root, subtree=True) is not None, root


def test_a_chain_given_as_one_string_is_refused():
    """One DID passed as the chain would be read letter by letter, and the
    excepts of its block would never hold."""
    a, h = "did:web:a.example", "did:web:h.example"
    rules = rules_of(fenced(a, "a-fence"), read_all(h, "h", "**"))
    assert rules.check(h, "read", TARGET, "reports/private/x", [a]).fence == "a-fence"
    for chain in (a, a.encode()):
        with pytest.raises(TypeError):
            rules.check(h, "read", TARGET, "reports/private/x", chain)
        with pytest.raises(TypeError):
            rules.fence_hit(h, "read", TARGET, "reports/private/x", chain)
        with pytest.raises(TypeError):
            rules_problem(rules, h, "read", TARGET, "reports/private/x", chain=chain)


def test_a_web_guard_call_is_fenced_on_every_host():
    rules = rules_of(
        {
            "did": "*",
            "allow": [
                {
                    "id": "web",
                    "action": "*",
                    "target": "*",
                    "resource": "**",
                    "except": ["https://api.example:8443/a/private"],
                }
            ],
        }
    )
    for host in ("api.example:8443", "evil.example:8443", "10.0.0.5", "evil.example"):
        url = f"GET https://{host}/a/private/x"
        # Without any_host only a host name with no port is in the https form.
        assert rules.check("did:web:x.example", "call", TARGET, url).allow is (
            host == "evil.example"
        )
        assert rules.check("did:web:x.example", "call", TARGET, url, any_host=True).fence == "web"
        beside = f"GET https://{host}/a/public/x"
        assert rules.check("did:web:x.example", "call", TARGET, beside, any_host=True).allow


def test_a_web_guard_path_call_keeps_its_first_part_as_a_host():
    """With any_host, only a web address's host counts for nothing. A path's
    first part, read as a host, still has to be the except's host."""
    rules = rules_of(
        {
            "did": "*",
            "allow": [
                {
                    "id": "web",
                    "action": "*",
                    "target": "*",
                    "resource": "**",
                    "except": ["169.254.169.254", "GET https://api.example/admin/**"],
                }
            ],
        }
    )
    for path in ("reports/public", "x/admin/y"):
        assert rules.check("did:web:x.example", "call", TARGET, path, any_host=True).allow
    for path in ("169.254.169.254/x", "api.example/admin/y"):
        assert rules.check("did:web:x.example", "call", TARGET, path, any_host=True).fence == "web"


def test_the_mcp_signer_gives_no_command_for_any_refusal_outside_scope(monkeypatch):
    """With an except in the policy, a refusal for a resource no rule allows
    reads the same as one an except makes, so the model cannot map the
    excepts by asking."""
    pytest.importorskip("mcp", reason="MCP SDK not installed")
    from vouch.servers import mcp_signer

    me_did, me = identity()
    narrow = {
        "did": me_did,
        "allow": [
            {
                "id": "keep-out",
                "action": "read",
                "target": TARGET,
                "resource": "reports/**",
                "except": ["reports/private"],
            }
        ],
    }
    monkeypatch.setattr(mcp_signer, "resolve_signer", lambda: me)
    monkeypatch.setattr(mcp_signer, "_operator_grant", lambda own: NoGrant)
    policy = Policy.from_dict({"version": 1, "rules": [narrow]}, env={})
    monkeypatch.setattr(mcp_signer, "_policy", lambda: policy)
    fenced_off = mcp_signer.check_action("read", TARGET, "reports/private/x", me_did)
    outside = mcp_signer.check_action("read", TARGET, "other/x", me_did)
    assert (
        fenced_off
        == outside
        == f"DENY: resource outside scope\nWhat to do: {help_for(REASON_RESOURCE_OUTSIDE_SCOPE)}"
    )
    for resource in ("reports/private/x", "other/x"):
        refusal = json.loads(mcp_signer._signing_refusal(me_did, "read", TARGET, resource))
        assert "fix" not in refusal
    # With no except in the policy the command is offered as before.
    plain = Policy.from_dict(
        {
            "version": 1,
            "rules": [
                {
                    "did": me_did,
                    "allow": [{"action": "read", "target": TARGET, "resource": "reports/**"}],
                }
            ],
        },
        env={},
    )
    monkeypatch.setattr(mcp_signer, "_policy", lambda: plain)
    assert "vouch policy init" in mcp_signer.check_action("read", TARGET, "other/x", me_did)
