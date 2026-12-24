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
import time

import pytest

from _guard_kit import identity
from vouch import cli
from vouch.guard import Call, Guard
from vouch.policy import Policy, load_policy
from vouch.policy.rules import (
    REASON_RESOURCE_OUTSIDE_SCOPE,
    RuleSet,
    load_policy_rules,
    load_rules,
)
from vouch.replay import MemoryNonceTracker
from vouch.servers._signing_rules import rules_problem, signing_refusal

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
    """T2: fenced Alice grants a helper; the helper reads the fenced path."""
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
    """T3: the * block's fence holds for a root calling on its own."""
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
    """T11: the caller cannot tell a fence from a path no rule allows."""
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


def test_a_resource_hidden_by_an_encoding_is_refused_at_the_guard(world):
    """T5 through the guard: an encoded letter never reaches the server."""
    credential = call(world["helper"], "reports/%70rivate/q3", parent_credential=world["grant"])
    decision = world["guard"].check(credential, Call("read", "reports/%70rivate/q3"))
    assert (decision.allowed, decision.reason) == (False, REASON_RESOURCE_OUTSIDE_SCOPE)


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
    assert rules.check(*b)


def test_64_long_excepts_against_a_long_name_answer_at_once():
    """T12: the same linear matcher, with the limits on except lists."""
    many = ["/".join(["a", "**"] * 31 + ["b%d" % i]) for i in range(64)]
    rules = rules_of({"did": "*", "allow": [{"action": "read", "resource": "**", "except": many}]})
    name = "/".join(["a"] * 4000)
    started = time.monotonic()
    assert rules.check("did:web:a.example", "read", TARGET, name)
    assert not rules.check("did:web:a.example", "read", TARGET, name + "/b7")
    assert time.monotonic() - started < 5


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
    """T10: signing asks the same rules."""
    policy = signer_policy(fenced("did:web:me.example"))
    refused = signing_refusal(policy, "did:web:me.example", "read", TARGET, "reports/private/x")
    assert refused is not None and refused.reason == REASON_RESOURCE_OUTSIDE_SCOPE
    assert signing_refusal(policy, "did:web:me.example", "read", TARGET, "reports/public/x") is None


def test_the_signer_refuses_a_grant_that_reaches_into_a_fence():
    """T2 at the signer: a grant for reports covers reports/private too."""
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


def test_a_grant_the_signer_cannot_read_is_refused_when_the_policy_has_an_except():
    me_did, _me = identity()
    policy = signer_policy(fenced(me_did))
    refused = signing_refusal(policy, me_did, "read", TARGET, "reports/x", parent=[])
    assert refused is not None and refused.grant


# -- a policy written back out ------------------------------------------------


def test_to_dict_keeps_every_except_and_reads_back_the_same():
    """T9: vouch policy check --show and the signer's policy amend."""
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
    assert entry["except"] == ["reports/private/**", "reports/hr/*"]
    rules = load_policy("vouch-policy.json").rules
    assert not rules.check(root, "read", "anything", "reports/private/q3")
    assert rules.check(root, "read", "anything", "reports/public/q3")


def test_policy_init_refuses_an_except_outside_every_resource(here, capsys):
    root, _ = identity()
    code, _out, err = run(
        capsys, "policy", "init", "--root", root, "--resource", "reports", "--except", "logs"
    )
    assert code == 1 and "--except logs" in err
    assert not os.path.exists("vouch-policy.json")


def test_a_signer_rule_added_beside_a_fence_says_the_fence_still_holds(here, capsys, no_identity):
    """T1: a rule added later by the command line does not quietly open a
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


@pytest.mark.parametrize("limit", [{"except": ["reports/private/**"]}, {"resource": "reports/**"}])
def test_the_python_starter_gate_refuses_a_policy_with_limits_it_does_not_check(tmp_path, limit):
    """T8: the generated gate compares the action alone, so it must not start
    on a policy whose resource limits it would ignore."""
    from vouch.tools import onboard

    did = "did:web:agent.example.com"
    document = onboard.policy_document(did, "read-only")
    document["rules"][0]["allow"][0].update(limit)
    if "except" in limit:
        document["rules"][0]["allow"][0]["resource"] = "reports/**"
    policy = tmp_path / "vouch-policy.json"
    policy.write_text(json.dumps(document))
    values = {
        "DID_LITERAL": json.dumps(did),
        "PUBLIC_KEY_JWK_LITERAL": json.dumps("{}"),
        "PQ_KEY_LINES": "",
        "POLICY_LITERAL": json.dumps(str(policy)),
        "GATE_CALL": "(False, None)",
    }
    source = onboard._VERIFIER_SNIPPETS["python"]
    for name, value in values.items():
        source = source.replace(f"@@{name}@@", value)
    pytest.importorskip("fastapi")
    with pytest.raises(SystemExit, match="checks the action alone"):
        exec(compile(source, "vouch-verifier.py", "exec"), {"__name__": "gate"})


def test_the_typescript_and_go_starter_gates_refuse_such_a_policy_too():
    from vouch.tools import onboard

    for lang in ("typescript", "go"):
        source = onboard._VERIFIER_SNIPPETS[lang]
        assert "checks the action alone" in source, lang
        assert "except" in source and '"**"' in source, lang
