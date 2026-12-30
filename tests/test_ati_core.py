"""The Agent Trust Index sweep: one hostile domain never stops it, and one card
naming thousands of DIDs never holds a worker for hours."""

import json
import os
import sys

import pytest

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(__file__)), "agent-trust-index"))
from ati import core  # noqa: E402

from vouch.profiles.reputation import grade


def test_a_domain_that_raises_records_no_signals(monkeypatch, capsys):
    def explode(domain, timeout=5):
        raise RecursionError("maximum recursion depth exceeded")

    monkeypatch.setattr(grade, "inspect_domain", explode)
    assert core.resolve_domain("hostile.test") == grade.empty_signals()
    assert "warning: hostile.test: RecursionError" in capsys.readouterr().err


def test_one_hostile_domain_does_not_stop_the_sweep(monkeypatch):
    def inspect(domain, timeout=5):
        if domain == "hostile.test":
            raise OverflowError("date value out of range")
        sig = grade.empty_signals()
        sig.update(has_did=True, has_verification_method=True, did=f"did:web:{domain}")
        return sig, []

    monkeypatch.setattr(grade, "inspect_domain", inspect)
    monkeypatch.setattr(
        core,
        "fetch_servers",
        lambda max_servers: [
            core.AgentRecord(name="good", title="", description="", domains=["good.test"]),
            core.AgentRecord(name="hostile", title="", description="", domains=["hostile.test"]),
        ],
    )
    results = {r["name"]: r for r in core.run(workers=2)}
    assert results["good"]["signals"]["has_did"] is True
    assert results["hostile"]["signals"]["has_did"] is False


def _card_naming(count):
    return {"agents": [f"did:web:agent{i}.example" for i in range(count)]}


def test_at_most_ten_dids_from_one_card_are_checked(monkeypatch):
    checked = []
    monkeypatch.setattr(
        core, "_resolve_declared_did", lambda did, sig, *_: checked.append(did) or ""
    )
    monkeypatch.setattr(
        grade,
        "inspect_domain",
        lambda domain, timeout=5: (grade.empty_signals(), [_card_naming(5000)]),
    )
    sig = core.resolve_domain("many.test")
    assert checked == [f"did:web:agent{i}.example" for i in range(core.MAX_DIDS_PER_CARD)]
    assert sig["reasons"]["declared_dids"] == (
        "checked the first 10 of the 5000 DIDs an agent card names"
    )


def test_a_card_within_the_cap_is_checked_in_full(monkeypatch):
    checked = []
    monkeypatch.setattr(
        core, "_resolve_declared_did", lambda did, sig, *_: checked.append(did) or ""
    )
    card = _card_naming(3)
    card["self"] = "did:web:few.test"  # the bare domain DID is not counted
    monkeypatch.setattr(
        grade, "inspect_domain", lambda domain, timeout=5: (grade.empty_signals(), [card])
    )
    sig = core.resolve_domain("few.test")
    assert len(checked) == 3 and "declared_dids" not in sig["reasons"]


def test_the_cap_is_noted_in_the_sweep_result(monkeypatch):
    monkeypatch.setattr(core, "_resolve_declared_did", lambda did, sig, *_: "")
    monkeypatch.setattr(
        grade,
        "inspect_domain",
        lambda domain, timeout=5: (grade.empty_signals(), [_card_naming(50)]),
    )
    monkeypatch.setattr(
        core,
        "fetch_servers",
        lambda max_servers: [
            core.AgentRecord(name="many", title="", description="", domains=["many.test"])
        ],
    )
    (result,) = core.run(workers=1)
    assert "first 10 of the 50" in result["signals"]["reasons"]["declared_dids"]
    json.dumps(result)  # the record is still plain JSON


@pytest.mark.parametrize("count", [0, 1, 10, 11])
def test_cap_boundaries(monkeypatch, count):
    checked = []
    monkeypatch.setattr(
        core, "_resolve_declared_did", lambda did, sig, *_: checked.append(did) or ""
    )
    monkeypatch.setattr(
        grade,
        "inspect_domain",
        lambda domain, timeout=5: (grade.empty_signals(), [_card_naming(count)]),
    )
    sig = core.resolve_domain("edge.test")
    assert len(checked) == min(count, core.MAX_DIDS_PER_CARD)
    assert ("declared_dids" in sig["reasons"]) == (count > core.MAX_DIDS_PER_CARD)


def test_a_card_too_deep_to_search_is_passed_over(monkeypatch):
    deep = []
    for _ in range(3000):
        deep = [deep]
    checked = []
    monkeypatch.setattr(
        core, "_resolve_declared_did", lambda did, sig, *_: checked.append(did) or ""
    )
    cards = [{"x": deep}, _card_naming(2)]
    monkeypatch.setattr(
        grade, "inspect_domain", lambda domain, timeout=5: (grade.empty_signals(), cards)
    )
    core.resolve_domain("deep.test")
    assert len(checked) == 2  # the next card is still searched


def _registry_page(servers):
    return {"servers": [{"server": server} for server in servers], "metadata": {}}


def test_an_agent_counts_only_its_own_hosts(monkeypatch):
    page = _registry_page(
        [
            {
                "name": "com.example/weather",
                "remotes": [
                    {"url": "https://example.com/mcp"},
                    {"url": "https://api.example.com/mcp"},
                    {"url": "https://vouch-protocol.org/mcp"},
                    {"url": "https://example.com.evil.test/mcp"},
                    {"url": "https://notexample.com/mcp"},
                ],
            },
            {
                "name": "io.github.alice/tool",
                "remotes": [
                    {"url": "https://alice.github.io/mcp"},
                    {"url": "https://bob.github.io/mcp"},
                ],
            },
            {"name": "weather", "remotes": [{"url": "https://example.com/mcp"}]},
            {"name": "com.ex ample/x", "remotes": [{"url": "https://ex ample.com/mcp"}]},
        ]
    )
    monkeypatch.setattr(core, "_fetch_json", lambda url: page)
    records = {r.name: r.domains for r in core.fetch_servers(None)}
    assert records == {
        "com.example/weather": ["api.example.com", "example.com"],
        "io.github.alice/tool": ["alice.github.io"],
        "weather": [],
        "com.ex ample/x": [],
    }


def test_own_domain_reads_the_reverse_dns_name():
    assert core.own_domain("com.example/weather") == "example.com"
    assert core.own_domain("COM.Example.mcp/x") == "mcp.example.com"
    assert core.own_domain("io.github.alice/tool") == "alice.github.io"
    for name in ("weather", "com/x", "com..example/x", "com.-bad/x", "", "com.exa_mple/x"):
        assert core.own_domain(name) is None, name


@pytest.mark.parametrize(
    "name",
    [
        "com.\u212aexample/x",  # the Kelvin sign folds to k when lowercased
        "com.ex\u00e1mple/x",
        "1.2.3.4/x",
        "4.3.2.1/x",
        "123.example/x",
        "io.github/x",
        "uk.co/x",
        "app.vercel/x",
        "com.herokuapp/x",
        "dev.pages/x",
        "app.netlify/x",
        "dev.fly/x",
        "com.onrender/x",
        "dev.workers/x",
    ],
)
def test_own_domain_refuses_names_no_single_owner_holds(name):
    assert core.own_domain(name) is None


def test_own_domain_keeps_a_name_under_a_shared_suffix():
    assert core.own_domain("io.github.alice/x") == "alice.github.io"
    assert core.own_domain("uk.co.example/x") == "example.co.uk"
    assert core.own_domain("com.example123/x") == "example123.com"
