"""``Rules``: allow rules written in Python, checked exactly as the policy file is.

One code path: ``Rules`` writes the policy document and reads it with the
loader the file goes through. So the shared decision vectors give the same
answers through both, every loader error vector fails the same way through
``Rules`` where ``Rules`` can write it, and nothing is allowed by default.
"""

from __future__ import annotations

import asyncio
import json
import os
from typing import Any, Dict, List, Optional, Tuple

import pytest

from vouch.exceptions import PolicyError
from vouch.policy import Policy, Rules, resolve_policy
from vouch.policy.rules import load_rules

HERE = os.path.dirname(os.path.abspath(__file__))
VECTORS = os.path.join(HERE, "..", "test-vectors", "policy-rules")


def _json(path: str) -> Any:
    with open(path, encoding="utf-8") as handle:
        return json.load(handle)


DID = "did:key:z6MkfNgp2mX1VXAdG8p2bfSamJrFyBFb4CTxzp2bHEdpctXz"


# -- writing a v2 rules document, or a policy document, with Rules -----------------


def _entries(blocks: Any, empty: bool = False) -> Optional[List[Tuple[Any, Dict[str, Any]]]]:
    """``[(did, entry)]`` for blocks Rules can write, or None: Rules always
    writes a list of ``{"did", "allow": [...]}`` objects, each with a rule.
    ``empty``: a block with no rule is left out, as it decides nothing."""
    if not isinstance(blocks, list):
        return None
    out = []
    for block in blocks:
        if not isinstance(block, dict) or set(block) - {"did", "allow"} or "did" not in block:
            return None
        if not isinstance(block.get("allow"), list) or not (block["allow"] or empty):
            return None  # Rules writes a block only for a rule in it
        for entry in block["allow"]:
            if not isinstance(entry, dict):
                return None
            out.append((block["did"], entry))
    return out


def _built(top: Dict[str, Any], entries: List[Tuple[Any, Dict[str, Any]]]) -> Rules:
    rules = Rules(**top)
    for did, entry in entries:
        entry = dict(entry)
        action = entry.pop("action", None)
        rules = rules.allow(action, did=did, **entry)
    return rules


def _v2_cases():
    cases = _json(os.path.join(VECTORS, "cases.json"))
    shared = _json(os.path.join(VECTORS, cases["default_rules"]))
    for case in cases["cases"]:
        yield pytest.param(case, case.get("rules", shared), cases["did"], id=case["name"])


@pytest.mark.parametrize("case,document,did", _v2_cases())
def test_rules_and_the_json_give_the_same_decision(case, document, did):
    """Each shared decision vector, through the JSON loader and through Rules."""
    from_json = load_rules(document)
    entries = (
        _entries(document.get("rules", []), empty=True)
        if isinstance(document, dict)
        and document.get("version") == 2
        and document.get("deny_default", True) is True
        else None
    )
    if entries is None:
        # Rules cannot write this document (it is about the file's own
        # version and shape); the JSON loader refuses it.
        assert not from_json.ok
        pytest.skip("a document Rules cannot write: the JSON loader refuses it")
    try:
        built = _built({}, entries)
    except PolicyError:
        # Rules refuses what the JSON loader also refuses: nothing is allowed.
        assert not from_json.ok
        return
    assert from_json.ok
    caller = case.get("did", did)
    # A case about a delegation chain names its DIDs, root first; any other
    # case is about a caller with no chain, as the shared vector runner reads it.
    chain = case.get("chain", [])
    call = (caller, case["action"], case["target"], case["resource"], chain)
    want = from_json.check(*call)
    got = built.policy(env={}).rules.check(*call)
    assert (got.allow, got.reason, got.rule_id, got.tier) == (
        want.allow,
        want.reason,
        want.rule_id,
        want.tier,
    )
    assert got.allow == case["expect"]["allow"] and got.reason == case["expect"]["reason"]


def _error_vectors():
    with open(os.path.join(HERE, "policy_files", "error_vectors.json"), encoding="utf-8") as h:
        for case in json.load(h)["cases"]:
            yield pytest.param(case, id=case["name"])


def _lines(error: PolicyError, source: str) -> List[str]:
    prefix = f"{source}: "
    out = []
    for line in str(error).splitlines():
        assert line.startswith(prefix), line
        out.append(line[len(prefix) :])
    return out


@pytest.mark.parametrize("case", _error_vectors())
def test_every_loader_error_fails_the_same_way_through_rules(case):
    """Rules gives an error exactly when the file gives one, and each line it
    gives is a line the file gives (Rules stops at the first step that fails,
    the file reads to the end)."""
    document = case.get("document")
    if not isinstance(document, dict) or "version" not in document:
        pytest.skip("Rules always writes a JSON object with a version")
    top = {k: v for k, v in document.items() if k != "rules"}
    entries = _entries(document["rules"]) if "rules" in document else []
    if entries is None:
        pytest.skip("Rules writes rules as a list of {did, allow} objects, each with a rule")
    if "target" in top and not isinstance(top["target"], str):
        pytest.skip("Rules takes target= as text")
    want = sorted(line.split(": ", 1)[1] for line in case["errors"])
    try:
        _built(top, entries).policy(env={})
    except PolicyError as e:
        got = _lines(e, "<rules>")
        assert want, f"Rules refused what the file accepts: {got}"
        assert set(got) <= set(want), (got, want)
        return
    assert want == [], f"the file refuses it and Rules does not: {want}"


def test_a_rules_document_is_the_one_a_person_would_write():
    rules = (
        Rules(target="crm", roots=[DID])
        .allow("read_customer", resource="customers/**")
        .allow("send_email", resource="mail/**", tier="sensitive", id="mail")
        .allow("audit", resource="**", did=DID, target="logs")
    )
    assert rules.to_dict() == {
        "version": 1,
        "target": "crm",
        "trust": {"roots": [DID]},
        "rules": [
            {
                "did": "*",
                "allow": [
                    {"action": "read_customer", "resource": "customers/**"},
                    {
                        "action": "send_email",
                        "resource": "mail/**",
                        "tier": "sensitive",
                        "id": "mail",
                    },
                ],
            },
            {"did": DID, "allow": [{"action": "audit", "target": "logs", "resource": "**"}]},
        ],
    }
    from_file = Policy.from_dict(json.loads(json.dumps(rules.to_dict())), env={})
    assert rules.policy(env={}).rules == from_file.rules
    assert rules.policy(env={}).trust == from_file.trust


# -- nothing is allowed by default ---------------------------------------------------


def test_empty_rules_allow_nothing():
    for empty in (Rules(), Rules(target="crm", issuers=[DID])):
        decision = empty.policy(env={}).rules.check(DID, "read", "crm", "anything")
        assert not decision.allow and decision.reason == "unknown did"


def test_a_guard_will_not_start_on_empty_rules():
    from vouch.guard import Guard

    with pytest.raises(PolicyError, match="no rules"):
        Guard(Rules(target="crm", issuers=[DID]))


def test_a_guard_will_not_start_on_rules_that_trust_nobody():
    from vouch.guard import Guard

    with pytest.raises(PolicyError, match="trusts nobody"):
        Guard(Rules(target="crm").allow("read", resource="**"))


def test_a_resource_is_required_and_never_means_everything():
    with pytest.raises(PolicyError) as by_rules:
        Rules(target="crm").allow("read")
    with pytest.raises(PolicyError) as by_file:
        Policy.from_dict(
            {"version": 1, "target": "crm", "rules": [{"did": "*", "allow": [{"action": "read"}]}]},
            source="<rules>",
            env={},
        )
    assert str(by_rules.value) == str(by_file.value)
    assert "/rules/0/allow/0/resource: must be a non-empty string" in str(by_rules.value)


def test_a_rule_needs_a_target():
    with pytest.raises(PolicyError, match="has no target and the policy has no top-level target"):
        Rules().allow("read", resource="**")
    assert (
        Rules()
        .allow("read", resource="**", target="crm")
        .policy(env={})
        .rules.check(DID, "read", "crm", "x")
    )


@pytest.mark.parametrize(
    "mistake,message",
    [
        ({"resourse": "**"}, '/rules/0/allow/0: unknown key "resourse"'),
        ({"resource": ""}, "/rules/0/allow/0/resource: must be a non-empty string"),
        ({"resource": "a/../b"}, "/rules/0/allow/0/resource: pattern is not a valid resource"),
        ({"resource": "/".join(["x"] * 65)}, "pattern has more than 64 segments"),
        ({"resource": "**", "tier": "high"}, "/rules/0/allow/0/tier: must be one of"),
        ({"resource": "**", "id": 3}, "/rules/0/allow/0/id: must be a string"),
        ({"resource": "**", "did": "x"}, '/rules/0/did: must be a DID or "*"'),
        ({"resource": "**", "target": ""}, "/rules/0/allow/0/target"),
    ],
)
def test_a_mistake_fails_at_the_line_that_made_it_with_the_files_message(mistake, message):
    with pytest.raises(PolicyError) as by_rules:
        Rules(target="crm").allow("read", **mistake)
    assert message in str(by_rules.value)
    assert str(by_rules.value).startswith("<rules>: ")


@pytest.mark.parametrize(
    "top,message",
    [
        ({"roots": "did:key:z6Mk"}, "/trust/roots: must be a list"),
        ({"issuers": ["bogus"]}, "/trust/issuers/0: is not a DID"),
        ({"target": ""}, "/target: must be a non-empty string"),
        ({"resourse": 1}, 'unknown key "resourse"'),
        ({"credential": {"maxLifetime": 3600}}, "/credential/maxLifetime: must be a duration"),
    ],
)
def test_a_mistake_in_the_rest_of_the_policy_fails_as_in_the_file(top, message):
    with pytest.raises(PolicyError, match=message.replace("(", r"\(")):
        Rules(**top)


def test_roots_given_twice_is_refused():
    with pytest.raises(ValueError, match="twice"):
        Rules(roots=[DID], trust={"roots": [DID]})
    with pytest.raises(ValueError, match="allow"):
        Rules(rules=[])


def test_a_rules_object_never_changes():
    base = Rules(target="crm", issuers=[DID])
    more = base.allow("read", resource="reports/**")
    assert len(base) == 0 and len(more) == 1
    document = more.to_dict()
    document["rules"][0]["allow"][0]["resource"] = "**"
    assert not more.policy(env={}).rules.check(DID, "read", "crm", "secrets/x").allow
    given = {"maxLifetime": "1h"}
    held = Rules(target="crm", credential=given)
    given["maxLifetime"] = 3600
    held.policy(env={})  # what was given was copied


def test_a_tuple_of_roots_is_a_list():
    assert Rules(roots=(DID,)).to_dict()["trust"] == {"roots": [DID]}


def test_repr_says_what_it_holds():
    assert repr(Rules(target="crm").allow("a", resource="**")) == "Rules(target='crm', 1 rule)"


# -- usable wherever a policy is taken -------------------------------------------------


def test_resolve_policy_takes_rules():
    rules = Rules(target="crm", issuers=[DID]).allow("read", resource="**")
    policy = resolve_policy(rules, env={})
    assert isinstance(policy, Policy) and policy.target == "crm"


def test_a_guarded_mcp_server_runs_on_rules():
    pytest.importorskip("mcp")
    from _mcp_kit import connect

    from vouch import AgentIdentity
    from vouch.guard.mcp import FastMCP
    from vouch.keys import generate_identity

    agent_id = AgentIdentity.from_keypair(generate_identity(), allow_key_export=False)
    rules = Rules(target="crm", issuers=[agent_id.did], checks={"revocation": False}).allow(
        "read_customer", resource="customers/**"
    )
    server = FastMCP("crm", policy=rules)
    ran: List[int] = []

    @server.tool(resource="customers/{id}")
    def read_customer(id: int) -> str:  # noqa: A002
        ran.append(id)
        return f"customer {id}"

    @server.tool()
    def delete_customer(id: int) -> str:  # noqa: A002
        ran.append(-id)
        return "deleted"

    async def go():
        async with connect(server) as session:
            read = await agent_id.call(session, "read_customer", id=1, target="crm")
            delete = await agent_id.call(session, "delete_customer", id=1, target="crm")
            return read, delete

    read, delete = asyncio.run(go())
    assert read.content[0].text == "customer 1"
    assert "not allowed" in delete.content[0].text or "no matching rule" in delete.content[0].text
    assert ran == [1]


def test_the_mcp_signer_takes_rules():
    pytest.importorskip("mcp")
    from vouch.servers import mcp_signer

    rules = Rules().allow("read", resource="reports/**", target="files", did=DID)
    mcp_signer._use_policy(rules)
    try:
        held = mcp_signer._policy()
        assert held.rules.check(DID, "read", "files", "reports/a")
        assert not held.rules.check(DID, "read", "files", "secrets/a")
    finally:
        mcp_signer._policy_cache.clear()


def test_verify_takes_rules():
    from vouch import Signer, generate_identity, verify

    kp = generate_identity()
    signer = Signer(private_key=kp.private_key_jwk, did=kp.did)
    credential = signer.sign(intent={"action": "read", "target": "crm", "resource": "c/1"})
    other = generate_identity().did

    refused = verify(
        credential, policy=Rules(target="crm", issuers=[other]).allow("read", resource="**")
    )
    assert not refused.valid and refused.reason == "the policy does not trust this issuer"
    out = verify(
        credential, policy=Rules(target="crm", issuers=[kp.did]).allow("read", resource="**")
    )
    assert out.valid, out.reason


def test_the_help_guide_example_runs_as_written():
    """The help guide's Rules example, with a real DID for the placeholder."""
    pytest.importorskip("mcp")
    from vouch.keys import generate_identity

    help_data = os.path.join(HERE, "..", "website", "src", "app", "help", "help-data.ts")
    if not os.path.exists(help_data):
        pytest.skip("website sources are not part of this checkout")
    with open(help_data, encoding="utf-8") as handle:
        text = handle.read().replace("\\`", "`")
    at = text.index('Rules(target="crm", roots=["did:key:z6Mk..."])')
    start = text.rindex("```python\n", 0, at) + len("```python\n")
    code = text[start : text.index("```", at)]
    boss = generate_identity().did
    space: Dict[str, Any] = {}
    exec(compile(code.replace("did:key:z6Mk...", boss), "help-data.ts", "exec"), space)
    rules = space["rules"]
    assert len(rules) == 2 and space["mcp"].name == "crm"
    check = rules.policy().rules.check
    assert check(boss, "read_customer", "crm", "customers/7/notes").allow
    assert not check(boss, "update_customer", "crm", "customers/7/notes").allow
    assert not check(boss, "delete_customer", "crm", "customers/7").allow


@pytest.mark.parametrize(
    "top",
    [
        {"freshness": {"tiers": {"routine": {"trustThreshold": float("nan")}}}},
        {"freshness": {"tiers": {"routine": {"trustThreshold": float("inf")}}}},
        {"checks": {"revocation": {True}}},
        {"credential": {1: "10m"}},
        {"credential": {"maxLifetime": object()}},
    ],
    ids=["nan", "infinity", "a set", "a key that is not text", "an object"],
)
def test_a_value_the_file_cannot_hold_is_refused(top):
    """A file is JSON text: it cannot hold NaN, a set or a key that is not text.
    So Rules refuses them too, even where the loader would read the value."""
    with pytest.raises(PolicyError, match="^<rules>: "):
        Rules(target="crm", **top)
    with pytest.raises(PolicyError, match="^<rules>: "):
        Rules(target="crm").allow("read", resource="**", **{"x": top})


@pytest.mark.parametrize(
    "rules",
    [
        lambda: Rules(target="crm\ud800"),
        lambda: Rules(target="crm").allow("read\udfff", resource="**"),
        lambda: Rules(target="crm").allow("read", resource="customers/\ud83d"),
    ],
    ids=["target", "action", "resource"],
)
def test_half_of_a_unicode_character_is_refused_as_the_file_refuses_it(rules, tmp_path):
    """A lone surrogate cannot be written in a file as UTF-8, and the loader
    refuses one written as an escape. So Rules refuses it too."""
    with pytest.raises(PolicyError, match="^<rules>: .*half of a Unicode character"):
        rules()
    file = tmp_path / "vouch-policy.json"
    file.write_text('{"version": 1, "target": "crm\\ud800", "rules": []}', encoding="utf-8")
    with pytest.raises(PolicyError):
        _load(file)


def _load(file: Any) -> Policy:
    from vouch.policy import load_policy

    return load_policy(str(file), env={})


def test_text_in_any_script_is_read_as_the_file_reads_it(tmp_path):
    rules = Rules(target="crm").allow("lire", resource="clients/café/**")
    file = tmp_path / "vouch-policy.json"
    file.write_text(json.dumps(rules.to_dict(), ensure_ascii=False), encoding="utf-8")
    check = rules.policy(env={}).rules.check
    assert check(DID, "lire", "crm", "clients/café/1").allow
    assert _load(file).rules == rules.policy(env={}).rules


def test_rules_are_always_true_even_with_no_rule():
    """``if rules:`` is True for any Rules, so it never reads as "no policy"."""
    assert bool(Rules()) is True
    assert bool(Rules(target="crm")) is True
    assert len(Rules()) == 0


def test_a_policy_given_as_a_dict_refuses_nan_as_the_file_does():
    document = {
        "version": 1,
        "target": "crm",
        "freshness": {"tiers": {"routine": {"trustThreshold": float("nan")}}},
        "rules": [],
    }
    with pytest.raises(PolicyError, match="trustThreshold: must be a number"):
        Policy.from_dict(document, env={})
