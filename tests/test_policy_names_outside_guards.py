"""What a policy says of one DID holds for that agent alone, and a stricter
tier of an agent holds for the agents below it, also where no guard decides:
``vouch.verify(policy=)``, ``vouch verify``, a fleet's chain, a grant to
revoke. The guards' own tests are test_delegatee_keys.py and
test_strictest_tier.py.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List

import pytest

import vouch
from tests._delegatee_keys import (
    EVERYTHING,
    TARGET,
    Party,
    call,
    grant,
    policy_of,
    signed,
)
from vouch import Call, Guard
from vouch.cli import main
from vouch.exceptions import PolicyError
from vouch.identity.fleet import verify_delegated_chain
from vouch.policy import Policy
from vouch.policy.revoking import signed_problem

pytestmark = pytest.mark.post_quantum_default

NO_KEY = "missing_mldsa_key"
READ = Call("read", "docs/q3")


@pytest.fixture(autouse=True)
def _own_home(tmp_path, monkeypatch):
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("VOUCH_DIR", str(tmp_path / ".vouch"))
    for name in ("VOUCH_GRANT", "VOUCH_KEY", "VOUCH_POLICY"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.chdir(tmp_path)


@pytest.fixture(scope="module")
def people() -> List[Party]:
    return [Party() for _ in range(5)]


def allow(did: str, **more: Any) -> Dict[str, Any]:
    return {"did": did, "allow": [{"action": "*", "resource": "**", **more}]}


def verify(credential: Any, policy: Policy, **more: Any) -> Any:
    return vouch.verify(credential, policy=policy, replay_store=False, **more)


def run(capsys: Any, *arguments: str) -> Any:
    code = 0
    try:
        code = main(list(arguments)) or 0
    except SystemExit as e:
        code = e.code
    said = capsys.readouterr()
    return code, said.out + said.err


def policies(owner: Party, named: Party) -> Dict[str, Policy]:
    """Each part of a policy that can name a caller, naming ``named``."""
    return {
        "issuers": policy_of([owner], trust={"issuers": [named.did]}),
        "roots": policy_of([owner], trust={"roots": [owner.did, named.did]}),
        "keys": policy_of([owner], {owner.did: owner.pin(), named.did: named.pin(False)}),
        "rules": policy_of([owner], None, [EVERYTHING, allow(named.did)]),
    }


@pytest.mark.parametrize("part", ["issuers", "roots", "keys", "rules"])
def test_verify_wants_a_key_of_its_own_from_a_caller_the_policy_names(people, part):
    owner, lead, named, last, _other = people
    lent = named.forged()
    first = grant(owner, lead)
    below = grant(lead, lent, first)
    policy = policies(owner, named)[part]
    for credential in (call(lent, below), call(last, grant(lent, last, below))):
        outcome = verify(credential, policy)
        assert (outcome.valid, outcome.reason) == (False, NO_KEY)
        # A guard gives the same answer.
        assert not Guard(policy, audit=False).check(credential, READ).allowed
    # The root's own word for it, and a pinned key, are enough.
    assert verify(call(named, grant(owner, named)), policy).valid
    keys = {**policy.to_dict()["trust"]["keys"], named.did: named.pin()}
    document = policy.to_dict()
    document["trust"]["keys"] = keys
    pinned = Policy.from_dict(document, env={})
    assert verify(call(named, grant(lead, named, first)), pinned).valid


def test_a_vitals_service_of_the_policy_has_a_key_of_its_own(people):
    """A guard asks for both signatures on a live pass, so it does not start
    without the vitals service's ML-DSA key. A grant that names another key
    for that DID gets nowhere."""
    owner, lead, named, last, _other = people
    settings = {"heartbeat": {"vitals": [named.did]}}
    without = policy_of([owner], **settings)
    lent = named.forged()
    below = grant(lead, lent, grant(owner, lead))
    calls = (call(lent, below), call(last, grant(lent, last, below)))
    for credential in calls:
        outcome = verify(credential, without)
        assert (outcome.valid, outcome.reason) == (False, NO_KEY)
    with pytest.raises(PolicyError, match="heartbeat.vitals: .* has no ML-DSA key"):
        Guard(without, audit=False)
    pinned = policy_of([owner], {owner.did: owner.pin(), named.did: named.pin()}, **settings)
    for credential in calls:
        assert not verify(credential, pinned).valid
        assert not Guard(pinned, audit=False).check(credential, READ).allowed
        assert "live session" not in str(verify(credential, pinned).reason)
    # Its own key passes: what is missing then is the live session alone.
    own = verify(call(named, grant(owner, named)), pinned)
    assert not own.valid and "needs a live session" in own.reason


def test_verify_takes_everybody_else_as_before(people):
    owner, lead, named, last, _other = people
    policy = policy_of([owner], None, [EVERYTHING, allow(named.did), allow(lead.did)])
    outcome = verify(call(last, grant(lead, last, grant(owner, lead))), policy)
    assert outcome.valid and outcome.passport.key_named_by == lead.did


def test_the_command_line_says_the_same(people, tmp_path, capsys):
    owner, lead, named, last, _other = people
    lent = named.forged()
    below = grant(lead, lent, grant(owner, lead))
    rules = [{"did": "*", "allow": [{"action": "read", "resource": "docs/q3"}]}, allow(named.did)]
    (tmp_path / "p.json").write_text(json.dumps(policy_of([owner], None, rules).to_dict()))
    (tmp_path / "lent.json").write_text(json.dumps(call(lent, below)))
    (tmp_path / "held.json").write_text(json.dumps(below))
    good = call(last, grant(lead, last, grant(owner, lead)))
    (tmp_path / "good.json").write_text(json.dumps(good))

    code, said = run(capsys, "verify", "good.json", "--policy", "p.json", "--json")
    assert code == 0, said
    assert json.loads(said)["key_named_by"] == lead.did
    code, said = run(capsys, "verify", "good.json", "--policy", "p.json")
    assert code == 0 and f"named by {lead.did}" in said
    code, said = run(capsys, "verify", "lent.json", "--policy", "p.json")
    assert code != 0, said
    # The grant to it holds: what it signs then does not.
    part = signed(lent, {**READ_INTENT, "delegatee": last.did}, below, True)
    (tmp_path / "chain.json").write_text(json.dumps([*below, part]))
    code, said = run(capsys, "verify", "chain.json", "--policy", "p.json")
    assert code != 0, said


READ_INTENT = {"action": "read", "target": TARGET, "resource": "docs"}


def test_a_key_the_callers_resolver_gives_is_a_name(people):
    owner, lead, named, _last, _other = people
    lent = named.forged()
    credential = call(lent, grant(lead, lent, grant(owner, lead)))
    pins = {owner.did: owner.keys["mldsa"]}
    options = {"trusted_root": [owner.did], "replay_store": False}
    known = {named.did: named.pin()["ed25519"]}
    assert vouch.verify(credential, mldsa_key_resolver=pins.get, **options).valid
    named_it = {"key_resolver": known.get, **options}
    refused = vouch.verify(credential, mldsa_key_resolver=pins.get, **named_it)
    assert (refused.valid, refused.reason) == (False, NO_KEY)
    good = call(named, grant(lead, named, grant(owner, lead)))
    both = {**pins, named.did: named.keys["mldsa"]}
    assert vouch.verify(good, mldsa_key_resolver=both.get, **named_it).valid


def test_the_core_gives_no_answer_when_the_names_were_not_sent(people):
    from vouch import _corecall

    owner, lead, helper, _last, _other = people
    credential = call(helper, grant(lead, helper, grant(owner, lead)))
    request = {
        "credential": credential,
        "now": credential["validFrom"],
        "trustedRoot": [owner.did],
        "mldsaKeys": {owner.did: owner.keys["mldsa"]},
        "checkStatus": False,
    }
    with pytest.raises(ValueError, match="callersByName must be sent"):
        _corecall.call("verify_decision", request)
    assert _corecall.call("verify_decision", dict(request, callersByName=[]))["valid"]
    # Where no post-quantum proof is asked for there is nothing to lend.
    lax = dict(request, requirePostQuantum=False)
    assert _corecall.call("verify_decision", lax)["valid"]
    with pytest.raises(ValueError, match="callersByName must be sent"):
        _corecall.call("verify_decision", dict(lax, requireSuites=["mldsa44-jcs-2024"]))


def test_the_tier_of_an_agent_above_holds_in_verify_too(people, tmp_path, capsys):
    owner, strict, below, other, vitals = people
    settings = {
        "heartbeat": {"vitals": [vitals.did]},
        "freshness": {"defaultTier": "routine", "tiers": {"routine": {"requireSession": False}}},
    }
    rules = [EVERYTHING, allow(strict.did, tier="critical")]
    policy = policy_of([owner], None, rules, **settings)
    first = grant(owner, strict)
    guard_only = vouch.verifier.REASON_POLICY_GUARD_TIER
    under = call(below, grant(strict, below, first))
    for credential in (call(strict, first), under):
        assert verify(credential, policy).reason == guard_only
    assert verify(call(other, grant(owner, other)), policy).valid
    (tmp_path / "p.json").write_text(json.dumps(policy.to_dict()))
    (tmp_path / "c.json").write_text(json.dumps(under))
    code, said = run(capsys, "verify", "c.json", "--policy", "p.json")
    assert code != 0 and guard_only in said
    # How old a status list may be follows the same tier.
    tier = vouch.verifier._allowing_tier(policy.rules, policy.freshness, under, TARGET, False)
    assert tier == "critical"


def fleet(owner: Party, chain: List[Any], **more: Any) -> Any:
    options = {"mldsa_key_resolver": {owner.did: owner.keys["mldsa"]}.get, **more}
    return verify_delegated_chain(
        chain, trusted_root=owner.did, replay_store=False, allow_did_resolution=False, **options
    )


def test_a_fleet_says_who_named_the_key(people):
    owner, lead, helper, _last, _other = people

    # Each link ends well before the one above it, whatever second it is made in.
    def link(seconds: int, who: Party, to: Any = None) -> Any:
        more = {"delegatee": to.did, "delegateeKeys": to.keys} if to is not None else {}
        return signed(who, {**READ_INTENT, **more}, None, True, valid_seconds=seconds)

    chain = [link(300, owner, lead), link(200, lead, helper), link(100, helper)]
    result = fleet(owner, chain)
    assert result.ok and result.leaf.key_named_by == lead.did
    pins = {p.did: p.keys["mldsa"] for p in (owner, helper)}
    pinned = fleet(owner, chain, mldsa_key_resolver=pins.get)
    assert pinned.ok and pinned.leaf.key_named_by is None


def test_a_saved_key_stands_before_the_one_a_grant_names(people):
    lead, helper, last, _a, _b = people
    lent = helper.forged()
    above = signed(
        lead, {**READ_INTENT, "delegatee": helper.did, "delegateeKeys": lent.keys}, None, True
    )
    part = signed(lent, {**READ_INTENT, "delegatee": last.did}, None, True)
    honest = helper.seal(part)

    def saved(_grant: Any) -> Any:
        return {"mldsa": {helper.did: helper.keys["mldsa"]}.get}

    for pins in ({lead.did: lead.pin(), helper.did: helper.pin(False)}, {lead.did: lead.pin()}):
        policy = policy_of([lead], pins)
        assert signed_problem(part, policy, above=[above]) is None
        assert signed_problem(part, policy, saved_keys=saved, above=[above]) is not None
        assert signed_problem(honest, policy, saved_keys=saved, above=[above]) is None


def test_the_walk_above_a_grant_stops_at_an_agent_that_comes_twice(people):
    from vouch.delegation.grants import _rule

    owner, lead, helper, last, _other = people

    def link(who: Party, to: Party) -> Any:
        intent = {**READ_INTENT, "delegatee": to.did, "delegateeKeys": to.keys}
        return signed(who, intent, None, True)

    policy = policy_of([owner])
    part = link(helper, last)
    straight = [link(owner, lead), link(lead, helper)]
    around = [link(owner, lead), link(lead, owner), link(owner, helper)]
    assert signed_problem(part, policy, above=straight) is None
    assert signed_problem(part, policy, above=around) is not None
    text = json.dumps(policy.to_dict())
    with pytest.raises(ValueError, match="could not be confirmed"):
        _rule("revokedEntry", what=[*around, part], now=part["validFrom"], policyText=text)


def test_a_name_that_ends_like_a_file_is_a_domain_when_there_is_no_such_file(
    people, tmp_path, capsys
):
    owner = people[0]
    code, said = run(capsys, "policy", "init", "--root", "x.txt", "--target", TARGET)
    assert code == 0, said
    assert "no file x.txt" in said
    path = tmp_path / "vouch-policy.json"
    assert json.loads(path.read_text())["trust"]["roots"] == ["did:web:x.txt"]
    code, said = run(capsys, "trust", "y.txt")
    assert code == 0 and "no file y.txt" in said
    (tmp_path / "z.txt").write_text(owner.line + "\n")
    code, said = run(capsys, "trust", "z.txt")
    assert code == 0 and "no file" not in said, said
    assert json.loads(path.read_text())["trust"]["roots"] == [
        "did:web:x.txt",
        "did:web:y.txt",
        owner.did,
    ]
    # Where only an agent can stand, a missing file is said to be missing.
    code, said = run(
        capsys, "delegate", "--to", "gone.txt", "--action", "read", "--resource", "docs"
    )
    assert code != 0


def test_a_grant_to_a_did_alone_is_what_it_was(people):
    """``to=`` a DID names no key, so a server of version 5.0.0 reads the
    grant as it always did."""
    owner, lead, helper, _last, _other = people
    what = {"action": "read", "target": TARGET, "resource": "docs"}
    by_did = owner.agent.delegate(to=lead.did, **what)
    assert "delegateeKeys" not in by_did["credentialSubject"]["intent"]
    part = lead.agent.delegate(to=helper.did, parent_credential=by_did, **what)
    assert "delegateeKeys" not in part["credentialSubject"]["intent"]
    by_line = owner.agent.delegate(to=lead.line, **what)
    assert by_line["credentialSubject"]["intent"]["delegateeKeys"] == lead.keys


def test_the_producer_or_robot_you_name_is_a_name(people, tmp_path, monkeypatch):
    """Each of these takes one DID from you and lets a chain vouch for it."""
    from vouch.integrations import gemini_robotics, mlflow, safetensors
    from vouch.verifier import Verifier, VerifyOutcome

    asked: List[Any] = []

    def seen(*_args: Any, **options: Any) -> VerifyOutcome:
        asked.append(list(options["_callers_by_name"]))
        return VerifyOutcome(False, None, "seen")

    owner = people[0]
    model = tmp_path / "m.safetensors"
    header = b'{"w":{"dtype":"U8","shape":[1],"data_offsets":[0,1]}}'
    model.write_bytes(len(header).to_bytes(8, "little") + header + b"\x01")
    safetensors.sign_safetensors(owner.agent.signer, str(model))
    folder = tmp_path / "model"
    folder.mkdir()
    (folder / "MLmodel").write_text("flavors: {}\n")
    signature = mlflow.sign_model(owner.agent.signer, str(folder))
    monkeypatch.setattr(Verifier, "verify", staticmethod(seen))
    monkeypatch.setattr(vouch, "verify", seen)
    safetensors.verify_safetensors(str(model), expected_issuer="maker.example")
    safetensors.verify_safetensors(str(model), trusted_root="maker.example")
    mlflow.verify_model(str(folder), signature, expected_issuer="maker.example")
    order = {"issuer": owner.did}
    gemini_robotics.check_motor_command(order, point=[0, 0, 0], robot=owner.did, trust={})
    assert asked == [["did:web:maker.example"], [], ["did:web:maker.example"], [owner.did]]


def test_the_revocation_tool_reads_the_keys_a_chain_names(people, monkeypatch):
    pytest.importorskip("mcp", reason="the MCP server needs the mcp package (Python 3.10+)")
    from vouch.servers import mcp_signer as notary

    owner, lead, helper, _last, _other = people
    policy = policy_of([owner])
    monkeypatch.setattr(notary, "_policy", lambda: policy)
    monkeypatch.setattr(notary, "_verify_policy", lambda: policy)
    first = grant(owner, lead)
    good = grant(lead, helper, first)
    assert notary.check_revocation(json.dumps(good)).startswith("NOT REVOCABLE")
    assert notary.check_revocation(json.dumps(call(helper, good))).startswith("NOT REVOCABLE")
    for bad in (
        grant(lead.forged(), helper, first),
        grant(lead, helper, grant(owner, lead, names=False)),
    ):
        assert notary.check_revocation(json.dumps(bad)).startswith("INVALID")


@pytest.fixture
def notary(monkeypatch):
    """The MCP server's checking tools, under a policy a test picks."""
    pytest.importorskip("mcp", reason="the MCP server needs the mcp package (Python 3.10+)")
    from vouch.servers import mcp_signer

    def under(policy: Policy, own: Any = None) -> Any:
        monkeypatch.setattr(mcp_signer, "_policy", lambda: policy)
        monkeypatch.setattr(mcp_signer, "resolve_signer", lambda: own)
        return mcp_signer

    return under


@pytest.mark.parametrize("part", ["issuers", "roots", "keys", "rules"])
def test_the_revocation_tool_wants_a_key_of_its_own_from_a_known_agent(people, notary, part):
    owner, lead, named, last, _other = people
    lent = named.forged()
    first = grant(owner, lead)
    policy = policies(owner, named)[part]
    borrowed = grant(lent, last, grant(lead, lent, first))
    tool = notary(policy)
    assert tool.check_revocation(json.dumps(borrowed)).startswith("INVALID")
    # The same with the last agent's own call, which carries the chain.
    assert tool.check_revocation(json.dumps(call(last, borrowed))).startswith("INVALID")
    # The honest agent too, until its key is pinned.
    honest = grant(named, last, grant(lead, named, first))
    assert tool.check_revocation(json.dumps(honest)).startswith("INVALID")
    document = policy.to_dict()
    document["trust"]["keys"] = {**document["trust"]["keys"], named.did: named.pin()}
    tool = notary(Policy.from_dict(document, env={}))
    assert tool.check_revocation(json.dumps(honest)).startswith("NOT REVOCABLE")
    assert tool.check_revocation(json.dumps(borrowed)).startswith("INVALID")
    # The root's own word is enough, and so is nobody knowing the name.
    if part != "vitals":
        straight = grant(named, last, grant(owner, named))
        assert notary(policy).check_revocation(json.dumps(straight)).startswith("NOT REVOCABLE")
    assert (
        notary(policy_of([owner]))
        .check_revocation(json.dumps(borrowed))
        .startswith("NOT REVOCABLE")
    )


def test_the_revocation_tool_takes_no_key_from_a_first_grant_of_a_mere_caller(people, notary):
    """An issuer this server trusts for its own calls is no root, so its grant
    does not speak for another agent the policy names."""
    root, caller, named, last, _other = people
    lent = named.forged()
    pins = {root.did: root.pin(), caller.did: caller.pin(), named.did: named.pin(False)}
    policy = policy_of([root], pins)
    chain = json.dumps(grant(lent, last, grant(caller, lent)))
    assert notary(policy).check_revocation(chain).startswith("INVALID")


def test_this_servers_own_name_is_known_to_its_tools(people, notary):
    owner, lead, own, last, _other = people
    lent = own.forged()
    chain = grant(lent, last, grant(lead, lent, grant(owner, lead)))
    tool = notary(policy_of([owner]), own.agent.signer)
    assert tool.check_revocation(json.dumps(chain)).startswith("INVALID")
    said = tool.verify(json.dumps(call(last, chain)))
    assert said.startswith("REJECTED"), said


@pytest.mark.parametrize("part", ["issuers", "roots", "keys", "rules"])
def test_the_verify_tool_wants_a_key_of_its_own_from_a_known_agent(people, notary, part):
    owner, lead, named, last, _other = people
    lent = named.forged()
    below = grant(lead, lent, grant(owner, lead))
    tool = notary(policies(owner, named)[part])
    for credential in (call(lent, below), call(last, grant(lent, last, below))):
        said = tool.verify(json.dumps(credential))
        assert said.startswith("REJECTED"), said


def test_the_verify_tool_says_who_named_the_key(people, notary):
    owner, lead, helper, _last, _other = people
    first = grant(owner, lead)
    tool = notary(policy_of([owner]))
    said = tool.verify(json.dumps(call(helper, grant(lead, helper, first))))
    assert said.startswith("VERIFIED") and f"post-quantum key named by: {lead.did}" in said
    pins = {owner.did: owner.pin(), helper.did: helper.pin()}
    pinned = notary(policy_of([owner], pins))
    said = pinned.verify(json.dumps(call(helper, grant(lead, helper, first))))
    assert said.startswith("VERIFIED") and "named by" not in said


@pytest.mark.parametrize("part", ["issuers", "roots", "keys", "rules"])
def test_a_grant_to_revoke_is_not_confirmed_by_a_lent_key(people, part):
    from vouch.delegation.grants import _rule

    owner, lead, named, last, _other = people

    def link(who: Party, to: Party) -> Any:
        intent = {**READ_INTENT, "delegatee": to.did, "delegateeKeys": to.keys}
        return signed(who, intent, None, True)

    lent = named.forged()
    policy = policies(owner, named)[part]
    text = json.dumps(policy.to_dict())

    def core(chain: List[Any]) -> Any:
        return _rule("revokedEntry", what=chain, now=chain[-1]["validFrom"], policyText=text)

    borrowed = [link(owner, lead), link(lead, lent), link(lent, last)]
    assert signed_problem(borrowed[-1], policy, above=borrowed[:-1]) is not None
    with pytest.raises(ValueError, match="could not be confirmed"):
        core(borrowed)
    # The root's own word for that agent, and an agent nobody names, are fine.
    chains = [[link(owner, lead), link(lead, last), link(last, _other)]]
    if part != "vitals":
        chains.append([link(owner, named), link(named, last)])
    for chain in chains:
        assert signed_problem(chain[-1], policy, above=chain[:-1]) is None
        assert core(chain)["entry"]["delegatee"] in (last.did, _other.did)


def test_the_core_says_when_the_names_were_left_out(people):
    from vouch import _corecall

    owner, lead, helper, _last, _other = people
    part = grant(lead, helper, grant(owner, lead, names=False), names=False, both=False)
    credential = call(helper, part, both=False)
    request = {
        "credential": credential,
        "now": credential["validFrom"],
        "trustedRoot": [owner.did],
        "mldsaKeys": {owner.did: owner.keys["mldsa"]},
        "requirePostQuantum": False,
        "checkStatus": False,
    }
    silent = _corecall.call("verify_decision", request)
    assert silent["valid"] and silent["namesNotSent"] is True
    told = _corecall.call("verify_decision", dict(request, callersByName=[]))
    assert told["valid"] and "namesNotSent" not in told
    # With a chain of one grant no name matters.
    one = call(lead, grant(owner, lead), both=True)
    assert "namesNotSent" not in _corecall.call("verify_decision", dict(request, credential=one))
